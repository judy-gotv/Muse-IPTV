//! XMLTV 解析器（开发文档 §1.1、§14.1），`quick-xml` 流式解析。
//!
//! 解析 `<tv>` 下的 `<channel id="..."><display-name>` 与
//! `<programme start="20261124080000 +0800" stop="..." channel="...">`
//! `<title>` / `<desc>` / `<category>`。时间格式为 XMLTV 的
//! `YYYYMMDDhhmmss ±HHMM`。
// 作者: Passwd Word

use chrono::{DateTime, FixedOffset, NaiveDate, TimeZone, Utc};
use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EpgError {
    #[error("xml error: {0}")]
    Xml(String),
    #[error("bad programme time: {0}")]
    BadTime(String),
    #[error("xmltv parse deadline exceeded")]
    DeadlineExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmltvChannel {
    pub id: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XmltvProgramme {
    pub channel: String,
    pub start: DateTime<Utc>,
    pub stop: DateTime<Utc>,
    pub title: String,
    pub desc: Option<String>,
    pub category: Option<String>,
}

#[derive(Debug, Default)]
pub struct XmltvData {
    pub channels: Vec<XmltvChannel>,
    pub programmes: Vec<XmltvProgramme>,
    /// 中6（v0.1.27）：超上限被丢弃的 channel/programme 条数。
    pub dropped: usize,
    /// C32-L9：畸形被跳过的 programme 条数（坏时间/无
    /// 标题/空 channel）——与截断 dropped 分开计，调用方
    /// 据比例判定源健康，不再静默假 ok。
    pub invalid: usize,
}

/// 中6（v0.1.27）：条目数与字段长度上限——64MB XMLTV 可含
/// 百万级 programme、多 String 分配放大数倍内存。真实 EPG
/// 源频道数千级、节目数十万级，上限留足余量；超限条目
/// 丢弃计数，不整批失败。
pub const MAX_CHANNELS: usize = 200_000;
pub const MAX_PROGRAMMES: usize = 1_000_000;
const MAX_ID_CHARS: usize = 256;
const MAX_DISPLAY_CHARS: usize = 512;
const MAX_TITLE_CHARS: usize = 1024;
const MAX_DESC_CHARS: usize = 8192;
const MAX_CATEGORY_CHARS: usize = 256;
/// 低7（v0.1.27）：单节目最长时长——1970→2100 的一条
/// 节目可长期霸占 now 查询；真实节目单条不超数天。
const MAX_PROGRAMME_DURATION_HOURS: i64 = 24 * 7;

/// 流式解析 XMLTV 文档。单个 programme 解析失败不中断整批（记入错误返回）。
pub fn parse_xmltv(input: &[u8]) -> Result<XmltvData, EpgError> {
    parse_xmltv_with_deadline(input, None)
}

/// C-M4（v0.1.31 审计）：带 deadline 的解析——循环内定期
/// 查时限，超时主动退出，不靠外层 timeout 弃 blocking
/// 任务留僵尸占线程+内存。
pub fn parse_xmltv_with_deadline(
    input: &[u8],
    deadline: Option<std::time::Instant>,
) -> Result<XmltvData, EpgError> {
    let mut reader = Reader::from_reader(input);
    reader.config_mut().trim_text(true);
    let mut data = XmltvData::default();
    let mut buf = Vec::new();

    let mut cur_channel_id: Option<String> = None;
    let mut cur_display: Option<String> = None;
    let mut cur_prog: Option<(String, String, String)> = None; // (channel, start, stop)
    let mut cur_title: Option<String> = None;
    let mut cur_desc: Option<String> = None;
    let mut cur_cat: Option<String> = None;
    let mut cur_text_for: Option<&'static str> = None;
    // C-M4：各文本槽已累积字符数计数器——旧版每段全量
    // 数累积串，64MB 小段 CDATA 二次方。
    let mut text_chars: [usize; 4] = [0; 4];
    let mut events_seen: usize = 0;
    // 低7：文本元素嵌套深度——子元素 End 不再清掉外层
    // 文本收集（旧版嵌套子元素使后段文本丢失）。
    let mut text_depth: usize = 0;

    loop {
        events_seen += 1;
        if events_seen % 4096 == 0 {
            if let Some(d) = deadline {
                if std::time::Instant::now() > d {
                    return Err(EpgError::DeadlineExceeded);
                }
            }
        }
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                b"channel" => {
                    cur_channel_id = attr(&e, b"id");
                    cur_display = None;
                    text_chars[0] = 0;
                }
                b"programme" => {
                    cur_prog = Some((
                        attr(&e, b"channel").unwrap_or_default(),
                        attr(&e, b"start").unwrap_or_default(),
                        attr(&e, b"stop").unwrap_or_default(),
                    ));
                    cur_title = None;
                    cur_desc = None;
                    cur_cat = None;
                    text_chars[1] = 0;
                    text_chars[2] = 0;
                    text_chars[3] = 0;
                }
                b"display-name" | b"title" | b"desc" | b"category" => {
                    if cur_text_for.is_none() {
                        cur_text_for = Some(match e.name().as_ref() {
                            b"display-name" => "display-name",
                            b"title" => "title",
                            b"desc" => "desc",
                            _ => "category",
                        });
                        text_depth = 1;
                    } else {
                        text_depth += 1;
                    }
                }
                _ => {
                    if cur_text_for.is_some() {
                        text_depth += 1;
                    }
                }
            },
            Ok(Event::Text(e)) => {
                if let Some(kind) = cur_text_for {
                    // C-L7：先判槽是否已满再解码分配；未满也
                    // 只借用 Cow 不 to_string 全量复制。
                    if !text_slot_full(kind, &text_chars) {
                        let text = e
                            .xml10_content()
                            .map_err(|e| EpgError::Xml(e.to_string()))?;
                        append_text(
                            kind,
                            &text,
                            &mut cur_display,
                            &mut cur_title,
                            &mut cur_desc,
                            &mut cur_cat,
                            &mut text_chars,
                        );
                    }
                }
            }
            // 中28：CDATA 标题/简介不再整段丢弃（不少 XMLTV
            // 源用 <![CDATA[...]]> 包标题）；与 Text 同口径拼接
            // （混合文本+CDATA 时累积而非覆盖）。
            Ok(Event::CData(e)) => {
                if let Some(kind) = cur_text_for {
                    if !text_slot_full(kind, &text_chars) {
                        let text = String::from_utf8_lossy(&e);
                        append_text(
                            kind,
                            &text,
                            &mut cur_display,
                            &mut cur_title,
                            &mut cur_desc,
                            &mut cur_cat,
                            &mut text_chars,
                        );
                    }
                }
            }
            Ok(Event::End(e)) => {
                match e.name().as_ref() {
                    b"channel" => {
                        if let Some(id) = cur_channel_id.take() {
                            if id.chars().count() > MAX_ID_CHARS
                                || data.channels.len() >= MAX_CHANNELS
                            {
                                data.dropped += 1;
                                cur_display = None;
                            } else {
                                data.channels.push(XmltvChannel {
                                    id,
                                    display_name: cur_display.take().unwrap_or_default(),
                                });
                            }
                        }
                    }
                    b"programme" => {
                        if let Some((channel, start, stop)) = cur_prog.take() {
                            // v0.1.20：单个 programme 时间畸形/区间
                            // 非法（stop<=start）只跳过该条，不中断
                            // 整批、更不 panic——远程 EPG 不可信，
                            // 一条坏数据不能让整个源同步失败。
                            // 低33：缺 stop 不再整条丢弃——按
                            // start+1 小时推导（XMLTV 部分源省略
                            // stop，节目单展示/now-next 需要区间；
                            // 下一节目入库后同 channel 的 now
                            // 查询按 start 倒序取最新，推导区间
                            // 不会遮蔽真实节目）。
                            let parsed = parse_xmltv_time(&start)
                                .and_then(|start| {
                                    if stop.trim().is_empty() {
                                        Ok((start, start + chrono::Duration::hours(1)))
                                    } else {
                                        parse_xmltv_time(&stop).map(|stop| (start, stop))
                                    }
                                })
                                .ok()
                                .filter(|(start, stop)| {
                                    stop > start
                                        && (*stop - *start).num_hours()
                                            <= MAX_PROGRAMME_DURATION_HOURS
                                });
                            if parsed.is_none() {
                                data.invalid += 1;
                            }
                            if let Some((start, stop)) = parsed {
                                // 低7：无 title 节目不入库（空串
                                // 标题只会污染节目单展示）。
                                let has_title =
                                    cur_title.as_deref().is_some_and(|t| !t.trim().is_empty());
                                if channel.trim().is_empty()
                                    || channel.chars().count() > MAX_ID_CHARS
                                    || !has_title
                                {
                                    data.invalid += 1;
                                } else {
                                    if data.programmes.len() >= MAX_PROGRAMMES {
                                        data.dropped += 1;
                                    } else {
                                        data.programmes.push(XmltvProgramme {
                                            channel,
                                            start,
                                            stop,
                                            title: cur_title.take().unwrap_or_default(),
                                            desc: cur_desc.take(),
                                            category: cur_cat.take(),
                                        });
                                    }
                                }
                            }
                            cur_title = None;
                            cur_desc = None;
                            cur_cat = None;
                        }
                    }
                    _ => {}
                }
                if cur_text_for.is_some() {
                    text_depth = text_depth.saturating_sub(1);
                    if text_depth == 0 {
                        cur_text_for = None;
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(EpgError::Xml(e.to_string())),
            _ => {}
        }
        buf.clear();
    }
    Ok(data)
}

/// 文本累积（Text 与 CData 共用）：同一元素内多段文本拼接
/// 而非后段覆盖前段；首段为空白时不引入前导空格。
fn text_slot_index(kind: &str) -> Option<(usize, usize)> {
    // (计数器下标, 字符上限)
    match kind {
        "display-name" => Some((0, MAX_DISPLAY_CHARS)),
        "title" => Some((1, MAX_TITLE_CHARS)),
        "desc" => Some((2, MAX_DESC_CHARS)),
        "category" => Some((3, MAX_CATEGORY_CHARS)),
        _ => None,
    }
}

fn text_slot_full(kind: &str, text_chars: &[usize; 4]) -> bool {
    text_slot_index(kind).is_some_and(|(i, max)| text_chars[i] >= max)
}

fn append_text(
    kind: &str,
    text: &str,
    display: &mut Option<String>,
    title: &mut Option<String>,
    desc: &mut Option<String>,
    cat: &mut Option<String>,
    text_chars: &mut [usize; 4],
) {
    let Some((idx, max)) = text_slot_index(kind) else {
        return;
    };
    let slot = match kind {
        "display-name" => display,
        "title" => title,
        "desc" => desc,
        _ => cat,
    };
    // C-M4：room 由计数器算，不再全量数累积串；只取
    // room 个字符，多余段直接丢弃不扫描全段计数。
    let room = max.saturating_sub(text_chars[idx]);
    if room == 0 {
        return;
    }
    let take: String = text.chars().take(room).collect();
    text_chars[idx] += take.chars().count();
    match slot {
        Some(existing) => existing.push_str(&take),
        None => *slot = Some(take),
    }
}

fn attr(e: &quick_xml::events::BytesStart, key: &[u8]) -> Option<String> {
    e.attributes().find_map(|a| {
        a.ok().and_then(|a| {
            if a.key.as_ref() == key {
                // C-L7：超长属性先截断再解实体——id/channel/
                // 时间字段合法长度远小于 1KB，截断后超长 id
                // 仍会被 MAX_ID_CHARS 丢弃、时间解析失败跳过。
                if a.value.len() > 1024 {
                    let mut end = 1024;
                    while end > 0 && std::str::from_utf8(&a.value[..end]).is_err() {
                        end -= 1;
                    }
                    return Some(String::from_utf8_lossy(&a.value[..end]).into_owned());
                }
                // v0.1.20：属性值解 XML 实体（&amp; 等），与文本
                // 内容同口径；解码失败回退原文有损转换。
                Some(
                    a.unescape_value()
                        .map(|v| v.into_owned())
                        .unwrap_or_else(|_| String::from_utf8_lossy(&a.value).into_owned()),
                )
            } else {
                None
            }
        })
    })
}

/// `20261124080000 +0800` → UTC；无时区时按 UTC 计。
///
/// v0.1.20 全函数化：任何畸形输入（偏移过短/非数字/超范围、
/// 日期时间分量越界、年份远古远未来）都返回 `BadTime`，绝不
/// panic（旧实现 `off.split_at(2)` 在畸形偏移上直接 panic，
/// 远程 EPG 一条坏数据即可打死 worker 同步轮）。支持
/// `YYYYMMDDhhmmss` 与省略秒的 `YYYYMMDDhhmm`，偏移
/// `±HHMM`/`±HH:MM`，偏移绝对值不得超过 14 小时。
pub fn parse_xmltv_time(s: &str) -> Result<DateTime<Utc>, EpgError> {
    let bad = || EpgError::BadTime(s.to_string());
    let mut parts = s.split_whitespace();
    let digits = parts.next().ok_or_else(bad)?;
    let offset = parts.next();
    if parts.next().is_some() {
        return Err(bad());
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) || !matches!(digits.len(), 12 | 14) {
        return Err(bad());
    }
    let num = |range: std::ops::Range<usize>| -> Result<i64, EpgError> {
        digits
            .get(range)
            .and_then(|v| v.parse::<i64>().ok())
            .ok_or_else(bad)
    };
    let year = num(0..4)? as i32;
    let month = num(4..6)? as u32;
    let day = num(6..8)? as u32;
    let hour = num(8..10)? as u32;
    let minute = num(10..12)? as u32;
    let second = if digits.len() == 14 {
        num(12..14)? as u32
    } else {
        0
    };
    // 远古/远未来与分量越界一律拒绝（EPG 节目时间应在合理纪元内）。
    if !(1970..=2100).contains(&year) || hour > 23 || minute > 59 || second > 59 {
        return Err(bad());
    }
    let naive = NaiveDate::from_ymd_opt(year, month, day)
        .and_then(|d| d.and_hms_opt(hour, minute, second))
        .ok_or_else(bad)?;
    let Some(off) = offset else {
        return Ok(naive.and_utc());
    };
    let (sign, rest) = match off.as_bytes().first() {
        Some(b'+') => (1i32, &off[1..]),
        Some(b'-') => (-1i32, &off[1..]),
        _ => return Err(bad()),
    };
    let rest = rest.replace(':', "");
    if rest.len() != 4 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let off_h: i32 = rest[..2].parse().map_err(|_| bad())?;
    let off_m: i32 = rest[2..].parse().map_err(|_| bad())?;
    if off_h > 14 || off_m > 59 || (off_h == 14 && off_m > 0) {
        return Err(bad());
    }
    let secs = sign * (off_h * 3600 + off_m * 60);
    let tz = FixedOffset::east_opt(secs).ok_or_else(bad)?;
    tz.from_local_datetime(&naive)
        .single()
        .map(|dt| dt.with_timezone(&Utc))
        .ok_or_else(bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<tv><channel id="cctv5.cn"><display-name>CCTV-5</display-name></channel>
<programme start="20261124080000 +0800" stop="20261124090000 +0800" channel="cctv5.cn"><title>体育新闻</title><desc>晨间体育</desc><category>体育</category></programme></tv>"#;

    #[test]
    fn parses_xmltv() {
        let d = parse_xmltv(SAMPLE.as_bytes()).unwrap();
        assert_eq!(d.channels.len(), 1);
        assert_eq!(d.channels[0].display_name, "CCTV-5");
        assert_eq!(d.programmes.len(), 1);
        assert_eq!(d.programmes[0].title, "体育新闻");
        // 08:00+0800 == 00:00 UTC
        assert_eq!(
            d.programmes[0].start.to_rfc3339(),
            "2026-11-24T00:00:00+00:00"
        );
    }

    /// v0.1.20：畸形时间全函数返回 Err 不 panic（旧 split_at(2)
    /// 在短偏移上 panic；非数字偏移旧实现静默按 0 处理）。
    #[test]
    fn malformed_times_error_instead_of_panicking() {
        for bad in [
            "",
            "garbage",
            "20261124080000 +08",
            "20261124080000 +8",
            "20261124080000 +abcd",
            "20261124080000 0800",
            "20261124080000 +2460",
            "20261124080000 +1460",
            "20261124080000 +1500",
            "20261324080000 +0800",
            "20260230080000 +0800",
            "20261124250000 +0800",
            "20261124086000 +0800",
            "20261124080060 +0800",
            "19691231235959 +0000",
            "21010101000000 +0000",
            "2026112408000 +0800",
            "20261124080000 +0800 extra",
            "２０２６１１２４０８００００ +0800",
        ] {
            assert!(parse_xmltv_time(bad).is_err(), "must reject {bad:?}");
        }
        // 合法变体：无偏移、省略秒、冒号偏移、负偏移、+1400。
        assert!(parse_xmltv_time("20261124080000").is_ok());
        assert!(parse_xmltv_time("202611240800 +0800").is_ok());
        assert!(parse_xmltv_time("20261124080000 +08:00").is_ok());
        assert!(parse_xmltv_time("20261124080000 -0530").is_ok());
        assert!(parse_xmltv_time("20261124080000 +1400").is_ok());
        assert_eq!(
            parse_xmltv_time("20261124080000 -0500")
                .unwrap()
                .to_rfc3339(),
            "2026-11-24T13:00:00+00:00"
        );
    }

    /// v0.1.20：坏 programme（畸形时间/stop<=start）只跳过该条，
    /// 好节目照常入库；属性实体解码。
    #[test]
    fn bad_programmes_are_skipped_not_fatal() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<tv><channel id="a&amp;b"><display-name>A&amp;B</display-name></channel>
<programme start="20261124080000 +08" stop="20261124090000 +0800" channel="a&amp;b"><title>坏偏移</title></programme>
<programme start="20261124100000 +0800" stop="20261124090000 +0800" channel="a&amp;b"><title>区间倒置</title></programme>
<programme start="20261124100000 +0800" stop="20261124100000 +0800" channel="a&amp;b"><title>零时长</title></programme>
<programme start="20261124080000 +0800" stop="20261124090000 +0800" channel="a&amp;b"><title>好节目</title></programme></tv>"#;
        let d = parse_xmltv(xml.as_bytes()).unwrap();
        assert_eq!(d.channels.len(), 1);
        assert_eq!(d.channels[0].id, "a&b");
        assert_eq!(d.programmes.len(), 1);
        assert_eq!(d.programmes[0].title, "好节目");
        assert_eq!(d.programmes[0].channel, "a&b");
    }

    #[test]
    fn cdata_title_and_missing_stop() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<tv><channel id="a"><display-name><![CDATA[频道A]]></display-name></channel>
<programme start="20261124080000 +0800" channel="a"><title><![CDATA[新闻<联播>]]></title><desc>前段<![CDATA[后段]]></desc></programme></tv>"#;
        let d = parse_xmltv(xml.as_bytes()).unwrap();
        assert_eq!(d.channels[0].display_name, "频道A");
        assert_eq!(d.programmes.len(), 1);
        assert_eq!(d.programmes[0].title, "新闻<联播>");
        assert_eq!(d.programmes[0].desc.as_deref(), Some("前段后段"));
        // 缺 stop 推导 start+1h。
        assert_eq!(
            (d.programmes[0].stop - d.programmes[0].start).num_seconds(),
            3600
        );
    }
    #[test]
    fn invalid_entries_counted_separately() {
        // C32-L9：坏时间/无标题计 invalid，不混 dropped。
        let xml = r#"<?xml version="1.0"?><tv><channel id="a"><display-name>A</display-name></channel><programme start="bad" stop="20261124090000 +0800" channel="a"><title>X</title></programme><programme start="20261124080000 +0800" stop="20261124090000 +0800" channel="a"></programme><programme start="20261124080000 +0800" stop="20261124090000 +0800" channel="a"><title>Good</title></programme></tv>"#;
        let d = parse_xmltv(xml.as_bytes()).unwrap();
        assert_eq!(d.programmes.len(), 1);
        assert_eq!(d.invalid, 2);
    }
}
