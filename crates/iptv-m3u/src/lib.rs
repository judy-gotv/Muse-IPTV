//! M3U / EXTINF 解析器（开发文档 §7）。
//!
//! 容错规则（§7.2）：BOM、CRLF、空行、重复频道、非法 URL、缺属性、超大文件
//! 均不得整批失败；逐条报错并汇总（`ParseOutcome.errors`）。
//! 支持的属性：`tvg-id` / `tvg-name` / `tvg-logo` / `group-title` /
//! `catchup` / `catchup-source` / `x-tvg-url` / `url-tvg`（订阅级 EPG 地址）。
// 作者: Passwd Word

use iptv_dto::M3uLineError;
use serde::{Deserialize, Serialize};

/// 解析后规范化的单频道（供 `iptv-store::upsert_channels` 消费）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedChannel {
    pub tvg_id: Option<String>,
    pub name: String,
    pub logo: Option<String>,
    pub group: Option<String>,
    pub url: String,
    pub catchup: Option<String>,
    pub catchup_source: Option<String>,
    /// 中31：`#EXTVLCOPT:key=value` 扩展行（http-user-agent /
    /// http-referrer 等），按出现顺序保留。落库/播放使用由
    /// store/proxy 侧决定，解析层不再丢弃。
    #[serde(default)]
    pub vlc_opts: Vec<(String, String)>,
    /// 中31：`#KODIPROP:key=value` 扩展行（inputstream 等）。
    #[serde(default)]
    pub kodi_props: Vec<(String, String)>,
}

/// 解析结果：成功频道 + 逐条错误 + 订阅级 EPG 地址。
#[derive(Debug, Clone, Default)]
pub struct ParseOutcome {
    pub channels: Vec<NormalizedChannel>,
    pub errors: Vec<M3uLineError>,
    pub x_tvg_url: Option<String>,
    /// 解析过的总行数（含空行与注释行）。
    pub total_lines: usize,
    /// C-M5（v0.1.31 审计）：频道数超上限被丢弃的条数。
    /// 大于 0 表示解析被截断，调用方不得做 missing
    /// 判定（尾部频道会被误判消失停用/删除）。
    pub dropped_channels: usize,
}

/// 逐行喂入的状态机：`parse_m3u`（整串）与 `parse_m3u_reader`（流式）
/// 共用，保证两种入口行为一致。
pub struct M3uParser {
    pending: Option<PendingChannel>,
    /// 中31：去重键 url+name——同 URL 不同名频道（多台共用
    /// 一条流）不再被误杀，只跳过完全重复条目。
    /// 中6（v0.1.27）：只存 64 位哈希——旧版存 url+name 全量
    /// 字符串副本，90 万台时与 channels 本体同量级再占一份。
    seen_keys: std::collections::HashSet<u64>,
    /// 中6：频道数超上限后丢弃的条数（结束时汇总报错）。
    dropped_channels: usize,
    out: ParseOutcome,
    /// 超过错误上限后丢弃的错误条数（防超大文件把 errors 撑爆内存）。
    dropped_errors: usize,
}

/// 逐条错误最多保留条数，超出后只计数，结束时补一条汇总。
pub const MAX_ERRORS: usize = 1000;

/// 中31：单行长度上限（字节）。超限行整行丢弃并记一条截断
/// 错误——旧版 read_line 单行无界，GB 级单行直接进内存。
pub const MAX_LINE_BYTES: usize = 64 * 1024;

/// 中6（v0.1.27）：单份订阅频道数上限。真实大源约 88 万台，
/// 200 万留足余量；20MB 极短行可解析出约 90 万台、本地上传
/// 不限大小时无上限可达千万级结构体驻留。超限条目跳过并
/// 汇总报错，不整批失败。
pub const MAX_CHANNELS: usize = 2_000_000;

/// 中6：单频道 EXTVLCOPT/KODIPROP 条数上限（落库本就不用
/// 这些 opts，无上限时单频道可挂百万条双分配元组）。
pub const MAX_OPTS_PER_CHANNEL: usize = 32;

/// 低8（v0.1.27）：字段落库前截断上限（字符数）——单行
/// 64KiB 上限下 name/logo/group/tvg 仍可达 64KiB 落库。
const MAX_NAME_CHARS: usize = 512;
const MAX_LOGO_CHARS: usize = 2048;
const MAX_GROUP_CHARS: usize = 512;
const MAX_TVG_CHARS: usize = 256;

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

/// 待配播放地址的频道（EXTINF + 其后扩展行累积）。
struct PendingChannel {
    line_no: usize,
    attrs: String,
    title: String,
    vlc_opts: Vec<(String, String)>,
    kodi_props: Vec<(String, String)>,
}

/// 错误信息里回显的行内容截断（中31：整行回显可达 MB 级）。
fn truncate_for_error(line: &str) -> String {
    const MAX: usize = 200;
    if line.len() <= MAX {
        return line.to_string();
    }
    let mut end = MAX;
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…(truncated, {} bytes)", &line[..end], line.len())
}

impl Default for M3uParser {
    fn default() -> Self {
        Self::new()
    }
}

impl M3uParser {
    pub fn new() -> Self {
        Self {
            pending: None,
            seen_keys: std::collections::HashSet::new(),
            dropped_channels: 0,
            out: ParseOutcome::default(),
            dropped_errors: 0,
        }
    }

    fn push_error(&mut self, line: usize, message: String) {
        if self.out.errors.len() < MAX_ERRORS {
            self.out.errors.push(M3uLineError { line, message });
        } else {
            self.dropped_errors += 1;
        }
    }

    /// 喂一行（行号从 1 起；调用方负责剥 BOM——只在首行出现）。
    pub fn feed_line(&mut self, line_no: usize, raw_line: &str) {
        self.out.total_lines += 1;
        // 中31：单行上限——整串入口同样受限（流式入口在
        // read_line 层另有有界读，见 parse_m3u_reader_progress）。
        if raw_line.len() > MAX_LINE_BYTES {
            // 低8（v0.1.27）：超限行跳过时清 pending——旧版
            // 超限 EXTINF 被跳过后，后续 URL 行错挂到上一
            // 频道。扩展行（opts）超限不清，不误杀待配频道。
            let head = raw_line.trim_start();
            if !head.starts_with("#EXTVLCOPT:") && !head.starts_with("#KODIPROP:") {
                // C32-L11：超限丢弃的频道计 dropped——调用方
                // 据此跳过 missing 判定，不误判尾部消失。
                if head.starts_with("#EXTINF:") || !head.starts_with('#') {
                    self.dropped_channels += 1;
                }
                self.pending = None;
            }
            self.push_error(
                line_no,
                format!(
                    "单行超过 {} 字节上限，已跳过: {}",
                    MAX_LINE_BYTES,
                    truncate_for_error(raw_line.trim())
                ),
            );
            return;
        }
        let line = raw_line.trim_end_matches(['\r', '\n']).trim();
        if line.is_empty() {
            return;
        }
        if line.starts_with("#EXTM3U") {
            if let Some(url) = parse_attr(line, "x-tvg-url").or_else(|| parse_attr(line, "url-tvg"))
            {
                // C-L6：订阅级 EPG 地址同样截断落库口径。
                self.out.x_tvg_url = Some(truncate_chars(&url, MAX_LOGO_CHARS));
            }
            return;
        }
        if let Some(rest) = line.strip_prefix("#EXTINF:") {
            // 中31：引号感知切分——group-title="新闻,综合" 里的
            // 逗号不再把标题切坏（取引号外的第一个逗号）。
            let Some(comma) = find_unquoted_comma(rest) else {
                // C-L6：畸形 EXTINF 清 pending——后续 URL 行
                // 不再错挂到上一频道。
                self.pending = None;
                self.dropped_channels += 1;
                self.push_error(line_no, "EXTINF 缺少逗号后的频道标题".into());
                return;
            };
            let (attrs, title) = (
                rest[..comma].to_string(),
                rest[comma + 1..].trim().to_string(),
            );
            if self.pending.is_some() {
                // 上一 EXTINF 无 URL 被覆盖：计 dropped+报错，
                // 不再静默丢失（C32-L10/L11）。
                self.dropped_channels += 1;
                self.push_error(line_no, "上一 #EXTINF 没有对应的播放地址".into());
            }
            self.pending = Some(PendingChannel {
                line_no,
                attrs,
                title,
                vlc_opts: Vec::new(),
                kodi_props: Vec::new(),
            });
            return;
        }
        // 中31：EXTVLCOPT / KODIPROP 扩展行解析并挂到待配频道
        // （出现在 EXTINF 与 URL 之间是标准形态；无 pending
        // 时忽略，不报错）。
        if let Some(rest) = line.strip_prefix("#EXTVLCOPT:") {
            if let (Some(pending), Some(kv)) = (&mut self.pending, parse_kv(rest)) {
                if pending.vlc_opts.len() < MAX_OPTS_PER_CHANNEL {
                    pending.vlc_opts.push(kv);
                }
            }
            return;
        }
        if let Some(rest) = line.strip_prefix("#KODIPROP:") {
            if let (Some(pending), Some(kv)) = (&mut self.pending, parse_kv(rest)) {
                if pending.kodi_props.len() < MAX_OPTS_PER_CHANNEL {
                    pending.kodi_props.push(kv);
                }
            }
            return;
        }
        if line.starts_with('#') {
            return; // 其他扩展行忽略
        }
        // 播放地址行
        let Some(pending) = self.pending.take() else {
            self.dropped_channels += 1;
            self.push_error(line_no, "播放地址前缺少 #EXTINF 行".into());
            return;
        };
        let _ = pending.line_no;
        if !is_playable_url(line) {
            self.dropped_channels += 1;
            self.push_error(
                line_no,
                format!("非法播放地址: {}", truncate_for_error(line)),
            );
            return;
        }
        if self.out.channels.len() >= MAX_CHANNELS {
            self.dropped_channels += 1;
            return;
        }
        let tvg_id =
            parse_attr(&pending.attrs, "tvg-id").map(|v| truncate_chars(&v, MAX_TVG_CHARS));
        let name = truncate_chars(
            &parse_attr(&pending.attrs, "tvg-name")
                .filter(|s| !s.is_empty())
                .unwrap_or(pending.title),
            MAX_NAME_CHARS,
        );
        let seen_key = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            line.hash(&mut h);
            name.hash(&mut h);
            h.finish()
        };
        if !self.seen_keys.insert(seen_key) {
            self.push_error(
                line_no,
                format!(
                    "重复频道（同地址同名），已跳过: {}",
                    truncate_for_error(line)
                ),
            );
            return;
        }
        self.out.channels.push(NormalizedChannel {
            tvg_id,
            name,
            logo: parse_attr(&pending.attrs, "tvg-logo")
                .map(|v| truncate_chars(&v, MAX_LOGO_CHARS)),
            group: parse_attr(&pending.attrs, "group-title")
                .map(|v| truncate_chars(&v, MAX_GROUP_CHARS)),
            url: line.to_string(),
            // C-L6：catchup 字段补截断（此前只有 name/logo/
            // group/tvg 截断，catchup 可达 64KiB 落库）。
            catchup: parse_attr(&pending.attrs, "catchup")
                .map(|v| truncate_chars(&v, MAX_GROUP_CHARS)),
            catchup_source: parse_attr(&pending.attrs, "catchup-source")
                .map(|v| truncate_chars(&v, MAX_LOGO_CHARS)),
            vlc_opts: pending.vlc_opts,
            kodi_props: pending.kodi_props,
        });
    }

    /// 收尾：悬空的 #EXTINF 报错；超限丢弃的错误补一条汇总。
    pub fn finish(mut self) -> ParseOutcome {
        if let Some(pending) = self.pending.take() {
            let line_no = pending.line_no;
            self.push_error(line_no, "最后一个 #EXTINF 没有对应的播放地址".into());
        }
        self.out.dropped_channels = self.dropped_channels;
        if self.dropped_channels > 0 {
            self.out.errors.push(M3uLineError {
                line: 0,
                message: format!(
                    "另有 {} 条频道被丢弃（超上限/畸形/非法地址）",
                    self.dropped_channels
                ),
            });
        }
        if self.dropped_errors > 0 {
            self.out.errors.push(M3uLineError {
                line: 0,
                message: format!(
                    "另有 {} 条错误已省略，仅保留前 {MAX_ERRORS} 条",
                    self.dropped_errors
                ),
            });
        }
        self.out
    }
}

/// 解析 M3U 文本。`#EXTINF:-1 <attrs>,<标题>` 后下一行非 `#` 即播放地址。
pub fn parse_m3u(input: &str) -> ParseOutcome {
    parse_m3u_with_deadline(input, None).expect("no deadline")
}

/// C-M4：带 deadline 的解析，超时返回 None——blocking
/// 任务主动退出，不留僵尸。
pub fn parse_m3u_with_deadline(
    input: &str,
    deadline: Option<std::time::Instant>,
) -> Option<ParseOutcome> {
    // C35-L12：入口先查——排队等 blocking 线程期间
    // deadline 已过时不再开工（旧版首查在 8192 行后，
    // 小文件超限也照常解析完）。
    if deadline.is_some_and(|d| std::time::Instant::now() > d) {
        return None;
    }
    // §7.2：BOM 必须剥离，否则首行 `#EXTM3U` 认不出来（同类教训：BOM 致 0 频道）。
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut p = M3uParser::new();
    // 低8（v0.1.27）：仅 CR 分隔（老 Mac 换行）整文件
    // 此前被当一行解析出 0 频道；无 LF 时按 CR 切行。
    // C35-L12：检查间隔 8192→1024 行（与 EPG L8 同口径）。
    if !input.contains('\n') && input.contains('\r') {
        for (idx, raw_line) in input.split('\r').enumerate() {
            if idx % 1024 == 1023 && deadline.is_some_and(|d| std::time::Instant::now() > d) {
                return None;
            }
            p.feed_line(idx + 1, raw_line);
        }
    } else {
        for (idx, raw_line) in input.lines().enumerate() {
            if idx % 1024 == 1023 && deadline.is_some_and(|d| std::time::Instant::now() > d) {
                return None;
            }
            p.feed_line(idx + 1, raw_line);
        }
    }
    Some(p.finish())
}

/// 流式解析 M3U：逐行读，不把整包攒进内存（上传不限大小后的安全兜底）。
/// `reader` 须是 `BufRead`（如文件 `BufReader`）；BOM 只剥首行。
pub fn parse_m3u_reader<R: std::io::BufRead>(reader: R) -> std::io::Result<ParseOutcome> {
    parse_m3u_reader_progress(reader, |_, _, _| {})
}

/// M16：带进度回调的流式解析。回调每读 `PROGRESS_EVERY_LINES` 行触发一次，
/// 参数为（已读总行数，已解析频道数，已累计错误数）；结束时再触发一次终态。
/// 供异步上传任务在解析中途上报进度，行为与 `parse_m3u_reader` 完全一致。
pub const PROGRESS_EVERY_LINES: usize = 2000;

pub fn parse_m3u_reader_progress<R: std::io::BufRead, F: FnMut(usize, usize, usize)>(
    reader: R,
    on_progress: F,
) -> std::io::Result<ParseOutcome> {
    parse_m3u_reader_progress_deadline(reader, on_progress, None).map(|o| o.expect("no deadline"))
}

/// C32-L13：带 deadline 的流式解析（上传任务用）——超时
/// 返回 Ok(None) 主动退出，不留僵尸占 blocking 线程。
pub fn parse_m3u_reader_progress_deadline<R: std::io::BufRead, F: FnMut(usize, usize, usize)>(
    mut reader: R,
    mut on_progress: F,
    deadline: Option<std::time::Instant>,
) -> std::io::Result<Option<ParseOutcome>> {
    // C35-L12：入口先查（同 parse_m3u_with_deadline）。
    if deadline.is_some_and(|d| std::time::Instant::now() > d) {
        return Ok(None);
    }
    let mut p = M3uParser::new();
    let mut line_no = 0usize;
    // C35-L12：距上次 deadline 检查已消费字节数——超长
    // 单行的丢弃段按字节查（见内层循环），不再等整行
    // 读完才查（GB 级单行旧版可越过 deadline 数分钟）。
    let mut bytes_since_check = 0usize;
    loop {
        // 中31：有界读行——最多读 MAX_LINE_BYTES+1 字节判定
        // 超限，超限行剩余部分分块丢弃到行尾，GB 级单行不再
        // 整行进内存。超限行以截断内容喂 feed_line 记错误。
        let mut buf: Vec<u8> = Vec::new();
        let mut oversized = false;
        loop {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
                break;
            }
            // C-L6：纯 CR 换行同样断行（旧版 reader 只认
            // LF，老 Mac 换行文件整包当一行）；CRLF 算一次。
            let (take, done, cr_terminated) =
                match chunk.iter().position(|b| *b == b'\n' || *b == b'\r') {
                    Some(pos) => (pos + 1, true, chunk[pos] == b'\r'),
                    None => (chunk.len(), false, false),
                };
            if !oversized {
                let room = (MAX_LINE_BYTES + 1).saturating_sub(buf.len());
                if take > room {
                    buf.extend_from_slice(&chunk[..room]);
                    oversized = true;
                } else {
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
            reader.consume(take);
            // C35-L12：每消费 1MiB 查一次 deadline——
            // 超长行丢弃/慢速读入都在此覆盖；正常行
            // （≤64KiB）由下方行级检查兜底，此处至多
            // 每 1MiB 多一次时钟读。
            bytes_since_check += take;
            if bytes_since_check >= 1024 * 1024 {
                bytes_since_check = 0;
                if deadline.is_some_and(|d| std::time::Instant::now() > d) {
                    return Ok(None);
                }
            }
            if done {
                if cr_terminated {
                    // CRLF 的 LF 一并吃掉，不多记空行。
                    let next = reader.fill_buf()?;
                    if next.first() == Some(&b'\n') {
                        reader.consume(1);
                    }
                }
                break;
            }
        }
        if buf.is_empty() && !oversized {
            break;
        }
        line_no += 1;
        // C35-L12：8192→1024 行一查（与 EPG L8 同口径）。
        if line_no % 1024 == 0 && deadline.is_some_and(|d| std::time::Instant::now() > d) {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&buf);
        let line = if line_no == 1 {
            text.strip_prefix('\u{feff}').unwrap_or(&text)
        } else {
            &text
        };
        // oversized 时 buf 恰为上限+1 字节，feed_line 的单行
        // 上限判定会记截断错误并跳过。
        p.feed_line(line_no, line);
        if line_no % PROGRESS_EVERY_LINES == 0 {
            on_progress(p.out.total_lines, p.out.channels.len(), p.out.errors.len());
        }
    }
    let out = p.finish();
    on_progress(out.total_lines, out.channels.len(), out.errors.len());
    Ok(Some(out))
}

/// 引号外第一个逗号的位置（中31）：双引号内逗号不算分隔；
/// 引号未闭合时返回 None（整行无合法标题分隔）。
fn find_unquoted_comma(s: &str) -> Option<usize> {
    let mut in_quotes = false;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => return Some(i),
            _ => {}
        }
    }
    None
}

/// `key=value` 扩展行解析（EXTVLCOPT/KODIPROP）：key 去空白
/// 小写化，value 原样去首尾空白；无 `=` 或 key 空返回 None。
fn parse_kv(rest: &str) -> Option<(String, String)> {
    let (k, v) = rest.split_once('=')?;
    let key = k.trim().to_ascii_lowercase();
    if key.is_empty() || key.len() > 128 {
        return None;
    }
    // C-L6：opts 值截断，单条不再 64KiB。
    Some((key, truncate_chars(v.trim(), MAX_LOGO_CHARS)))
}

fn is_playable_url(u: &str) -> bool {
    // 中31：scheme 大小写不敏感（HTTP:// 不再被拒）；URL
    // 上限放宽到 8192（带长签名参数的地址合法存在，旧
    // 2048 会误杀；单行上限另行兜底总量）。
    let lower = u.get(..8).unwrap_or(u).to_ascii_lowercase();
    (lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("rtmp://")
        || lower.starts_with("rtsp://"))
        && !u.contains(' ')
        // 低8（v0.1.27）：tab/控制字符不进库（下游 Url 解析
        // 口径虽一致，落库与日志回显都可能被污染）。
        && !u.bytes().any(|b| b < 0x20 || b == 0x7f)
        && u.len() <= 8192
}

/// 解析 `key="value"` 或 `key=value` 形式的属性（容错：无引号、单引号）。
/// 中31 边界：key 必须在词边界出现（前一字符为空白或行首，
/// 且不被更长属性名包含——`x-tvg-id=` 不再误匹配 `tvg-id`，
/// 属性值里出现的 `key=` 子串也不再误命中：逐个候选位置
/// 校验前置边界与引号状态）。
fn parse_attr(attrs: &str, key: &str) -> Option<String> {
    // 中5（v0.1.27）：单遍增量扫描维护引号奇偶——旧版每个
    // 候选位置全量数前缀引号，64KiB 畸形 attrs 约 108ms、
    // 20MB 订阅约 36 秒单线程 CPU（二次方）。语义不变：
    // 词边界（行首或前一字符空白）+ 不在双引号内才命中。
    // C-L6：属性名大小写不敏感（TVG-ID= 等变体不再漏）。
    let needle = format!("{key}=");
    let bytes = attrs.as_bytes();
    let mut in_quotes = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                in_quotes = !in_quotes;
                i += 1;
            }
            _ => {
                let boundary_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
                if boundary_ok
                    && !in_quotes
                    && attrs[i..]
                        .get(..needle.len())
                        .is_some_and(|h| h.eq_ignore_ascii_case(&needle))
                {
                    let rest = &attrs[i + needle.len()..];
                    let value = if let Some(stripped) = rest.strip_prefix('"') {
                        stripped.split('"').next().unwrap_or("").to_string()
                    } else if let Some(stripped) = rest.strip_prefix('\'') {
                        stripped.split('\'').next().unwrap_or("").to_string()
                    } else {
                        rest.split_whitespace().next().unwrap_or("").to_string()
                    };
                    return if value.is_empty() { None } else { Some(value) };
                }
                i += 1;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\u{feff}#EXTM3U x-tvg-url=\"https://example.com/epg.xml\"\r\n#EXTINF:-1 tvg-id=\"cctv5.cn\" tvg-name=\"CCTV-5\" tvg-logo=\"https://cdn/cctv5.png\" group-title=\"体育\",CCTV-5 体育\r\nhttps://example.com/live/cctv5.m3u8\r\n#EXTINF:-1 tvg-id=\"cctv1.cn\",CCTV-1\r\nhttps://example.com/live/cctv1.m3u8\r\n#EXTINF:-1 tvg-id=\"bad\",Bad\r\nnot a url\r\n#EXTINF:-1 tvg-id=\"dup\",Dup\r\nhttps://example.com/live/cctv5.m3u8\r\n";

    #[test]
    fn parses_sample_with_bom_and_errors() {
        let out = parse_m3u(SAMPLE);
        assert_eq!(
            out.x_tvg_url.as_deref(),
            Some("https://example.com/epg.xml")
        );
        // 中31：同 URL 不同名（Dup）不再去重误杀，共 3 台。
        assert_eq!(out.channels.len(), 3);
        assert_eq!(out.channels[0].name, "CCTV-5");
        assert_eq!(out.channels[0].group.as_deref(), Some("体育"));
        assert_eq!(
            out.channels[0].logo.as_deref(),
            Some("https://cdn/cctv5.png")
        );
        assert_eq!(out.channels[1].name, "CCTV-1"); // 无 tvg-name 时回退标题
        assert_eq!(out.errors.len(), 2); // 非法 URL + dropped 汇总（C32-L11）
        assert_eq!(out.dropped_channels, 1);
    }

    #[test]
    fn empty_and_header_only() {
        assert!(parse_m3u("").channels.is_empty());
        assert!(parse_m3u("#EXTM3U\n").channels.is_empty());
    }

    #[test]
    fn progress_callback_reports_monotonic_counts() {
        // M16：回调行数/频道数单调不减，终态与无回调解析一致。
        let mut seen: Vec<(usize, usize, usize)> = Vec::new();
        let out = parse_m3u_reader_progress(std::io::Cursor::new(SAMPLE), |l, c, e| {
            seen.push((l, c, e));
        })
        .unwrap();
        let via_reader = parse_m3u_reader(std::io::Cursor::new(SAMPLE)).unwrap();
        assert_eq!(out.channels.len(), via_reader.channels.len());
        assert_eq!(out.total_lines, via_reader.total_lines);
        assert_eq!(out.errors.len(), via_reader.errors.len());
        assert!(!seen.is_empty());
        let last = *seen.last().unwrap();
        assert_eq!(
            last,
            (out.total_lines, out.channels.len(), out.errors.len())
        );
        for w in seen.windows(2) {
            assert!(w[1].0 >= w[0].0 && w[1].1 >= w[0].1 && w[1].2 >= w[0].2);
        }
    }

    #[test]
    fn reader_matches_whole_string() {
        let out = parse_m3u(SAMPLE);
        let via_reader = parse_m3u_reader(std::io::Cursor::new(SAMPLE.as_bytes())).unwrap();
        assert_eq!(via_reader.channels, out.channels);
        assert_eq!(via_reader.errors.len(), out.errors.len());
        assert_eq!(via_reader.x_tvg_url, out.x_tvg_url);
        assert_eq!(via_reader.total_lines, SAMPLE.lines().count());
        assert_eq!(out.total_lines, SAMPLE.lines().count());
    }

    #[test]
    fn errors_capped_with_summary() {
        // 2005 条坏行：只保留前 1000 条 + 1 条汇总，不无限增长。
        let mut text = String::from("#EXTM3U\n");
        for i in 0..2005 {
            text.push_str(&format!("#EXTINF:-1,Bad{i}\nnot a url\n"));
        }
        let out = parse_m3u(&text);
        // +1 错误省略汇总 +1 dropped 汇总（C32-L11）。
        assert_eq!(out.errors.len(), MAX_ERRORS + 2);
        assert!(out.errors[MAX_ERRORS + 1].message.contains("条错误已省略"));
    }

    #[test]
    fn quoted_comma_extvlcopt_and_case_insensitive_scheme() {
        let text = "#EXTM3U\n#EXTINF:-1 tvg-id=\"a\" group-title=\"新闻,综合\",标题,带逗号\n#EXTVLCOPT:http-user-agent=MyUA/1.0\n#KODIPROP:inputstream.adaptive.manifest_type=hls\nHTTP://example.com/a.m3u8\n";
        let out = parse_m3u(text);
        assert_eq!(out.channels.len(), 1, "{:?}", out.errors);
        assert_eq!(out.channels[0].group.as_deref(), Some("新闻,综合"));
        assert_eq!(out.channels[0].name, "标题,带逗号");
        assert_eq!(
            out.channels[0].vlc_opts,
            vec![("http-user-agent".to_string(), "MyUA/1.0".to_string())]
        );
        assert_eq!(out.channels[0].kodi_props.len(), 1);
    }

    #[test]
    fn parse_attr_word_boundary() {
        // x-tvg-id 不误匹配 tvg-id；属性值内的子串不误命中。
        let text = "#EXTM3U\n#EXTINF:-1 x-tvg-id=\"wrong\" tvg-name=\"tvg-id=fake\",Name\nhttps://example.com/a.m3u8\n";
        let out = parse_m3u(text);
        assert_eq!(out.channels.len(), 1);
        assert_eq!(out.channels[0].tvg_id, None);
        assert_eq!(out.channels[0].name, "tvg-id=fake");
    }

    #[test]
    fn oversized_line_skipped_with_truncated_error() {
        let big = "x".repeat(MAX_LINE_BYTES + 100);
        let text =
            format!("#EXTM3U\n#EXTINF:-1,A\n{big}\n#EXTINF:-1,B\nhttps://example.com/b.m3u8\n");
        let out = parse_m3u_reader(std::io::Cursor::new(text.as_bytes())).unwrap();
        assert_eq!(out.channels.len(), 1);
        assert_eq!(out.channels[0].name, "B");
        assert!(out.errors.iter().all(|e| e.message.len() < 1000));
    }
    /// C35-L12：超长单行丢弃段也查 deadline——慢速
    /// 读入的无换行大行在 deadline 后主动退出，不等
    /// 整行读完；已过期 deadline 入口即拒。
    #[test]
    fn reader_deadline_covers_oversized_line_discard() {
        struct SlowReader {
            remaining: usize,
            chunk: Vec<u8>,
            consumed: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }
        impl std::io::Read for SlowReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let inner = <Self as std::io::BufRead>::fill_buf(self)?;
                let n = inner.len().min(buf.len());
                buf[..n].copy_from_slice(&inner[..n]);
                <Self as std::io::BufRead>::consume(self, n);
                Ok(n)
            }
        }
        impl std::io::BufRead for SlowReader {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                if self.remaining == 0 {
                    return Ok(&[]);
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
                let n = self.remaining.min(8192);
                Ok(&self.chunk[..n])
            }
            fn consume(&mut self, amt: usize) {
                self.remaining = self.remaining.saturating_sub(amt);
                self.consumed
                    .fetch_add(amt, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let consumed = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let total = 8 * 1024 * 1024;
        let reader = SlowReader {
            remaining: total,
            chunk: vec![b'x'; 8192],
            consumed: consumed.clone(),
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(50);
        let out = parse_m3u_reader_progress_deadline(reader, |_, _, _| {}, Some(deadline)).unwrap();
        assert!(out.is_none(), "deadline 后应主动退出");
        assert!(
            consumed.load(std::sync::atomic::Ordering::SeqCst) < total,
            "不应把整行读完才退出"
        );
        // 入口已过期：小文件也不开工。
        let past = std::time::Instant::now() - std::time::Duration::from_secs(1);
        let out = parse_m3u_reader_progress_deadline(
            std::io::Cursor::new(SAMPLE.as_bytes()),
            |_, _, _| {},
            Some(past),
        )
        .unwrap();
        assert!(out.is_none());
        assert!(parse_m3u_with_deadline(SAMPLE, Some(past)).is_none());
    }

    #[test]
    fn dropped_counts_malformed_and_orphan() {
        // C32-L10/L11：畸形 EXTINF、缺 EXTINF 的 URL、
        // 非法地址均计 dropped（missing 判定据此跳过）。
        let text = "#EXTM3U\n#EXTINF:-1 no-comma\nhttp://example.com/a.m3u8\nhttp://example.com/orphan.m3u8\n#EXTINF:-1,Bad\nnot a url\n#EXTINF:-1,Good\nhttp://example.com/g.m3u8\n";
        let out = parse_m3u(text);
        assert_eq!(out.channels.len(), 1);
        assert!(
            out.dropped_channels >= 2,
            "dropped={}",
            out.dropped_channels
        );
    }
}
