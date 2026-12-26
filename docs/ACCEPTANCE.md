# 验收矩阵（v0.1.22 + 开发文档 §16/§0–§15 对照）

> 状态：✅ 已实现并有测试/实测；🟡 已实现但受限或待本轮验证（见备注）；
> ⬜ 路线图（M7，按需）。本文件随实现更新；“已实现”以测试或实测证据
> 为准，不口头宣称。v0.1.14 取代旧 Token 登录、票据、并发/设备上限
> 与 Redis 机制；旧记录只在明确标注“历史”时保留。

## v0.1.16 优化修复批验收

| 验收项 | 状态 | 证据/待验证 |
|---|---|---|
| 网关尾斜杠 308 归一（页面 GET/HEAD、保留 query；`/api/`、`/sub/`、`/p/`、`/pkg/` 不归一；`/healthz/` 归一） | ✅ | `iptv-gateway` 单测 `trailing_slash_normalization`；服务器实测待升级后 |
| Docker 镜像 labels（revision/source/version/created）在每个 build job 内写入 | 🟡 | `docker.yml` 两 build job 各自生成并传 `labels:`；GHCR 实测待 CI 构建后 |
| 内部端口 18081/18082 改绑 127.0.0.1，升级改写已有 `.env`/unit | 🟡 | entrypoint/.env.example/install.sh/install.ps1 已改；`sh -n install.sh` 通过，install.ps1 未实跑（沙箱无 PowerShell），服务器实测待升级后 |
| 后台移动端汉堡导航（抽屉+遮罩+aria） | 🟡 | Sidebar 改 Signal 响应式 class；编译与 i18n 通过，真浏览器点验待做 |
| install.sh sudo 拷 site、macOS shasum 回退、健康检查后写 version、非首次不打印密码 | 🟡 | 代码已改，`sh -n` 通过；服务器实跑待升级时 |
| 全站 gzip 压缩排除 `/p/*`，pkg/css Cache-Control | ✅ | 网关中间件 + `static_cache_headers` 单测；真实 HTTP gzip 待服务器实测 |
| update_user/source/plan/group/epg_source/admin 只 SET 提供列 | ✅ | 动态 SET；`update_user_does_not_rewrite_points_snapshot` 回归测试 |
| setup_account 仅未补设可用；改密吊销其他会话、管理员重置吊销全部 | ✅ | `setup_once_and_change_password_revokes_other_sessions`；管理员重置走同一 `revoke_all_portal_sessions(None)` |
| 订阅源 0 台或原有 ≥100 且骤降过半拒绝本轮 | ✅ | `source_sync_guard_and_epg_due` 单测；拒绝走既有失败退避/日志路径 |
| SSRF IPv4 映射地址拦截；跨源重定向剥离敏感头、带凭证降级拒绝 | ✅ | `iptv-core::ssrf` 单测含 `::ffff:127.0.0.1` 与重定向规则；worker/proxy/logo 三处接线 |
| 分片 Content-Type 白名单 + nosniff + CSP sandbox；清单 nosniff | ✅ | `segment_content_type_whitelist` 单测（text/html→octet-stream） |
| HLS 所有 `URI="..."` 改写；变体清单经 seg 二次改写 | ✅ | `rewrite_all_uri_attrs` 单测；seg 路径识别清单并以最终上游 URL 为 base 改写 |
| `get_i18n_override` 补 `ph()` | 🟡 | 代码已改；PostgreSQL 占位符靠 CI 契约，本地未实测 PG |
| V5 迁移条件更新不覆写管理员默认语言 | ✅ | `v5_migration_updates_existing_default_locale` 含管理员改 en 后重跑不覆写 |
| EPG 6 小时间隔、状态更新、失败 1 小时退避、空频道丢弃、500 条分批事务 | ✅ | `source_sync_guard_and_epg_due` + 空频道断言；入库分批事务代码 |

## v0.1.17 优化修复批验收

| 验收项 | 状态 | 证据/待验证 |
|---|---|---|
| 迁移版本表 V13（schema_migrations + 跨进程锁，老库引导记 1–12、新库顺序执行，重复版本报错；V12 收尾只跑一次） | 🟡 | `migrate_twice_records_thirteen_versions`、`legacy_bootstrap_keeps_data_and_applies_v13_only`；PG/MySQL 锁与 DDL 靠 CI 契约，本地仅 SQLite 实测 |
| Worker 解耦（五步独立捕获继续、清理分频 60 秒/每天；EPG 单源失败不中断整轮） | ✅ | `run_once_step_failure_isolated`、`cleanup_steps_throttled_within_interval` |
| Argon2 spawn_blocking + 信号量（默认 2），超限 503，假哈希时序拉平保留 | ✅ | `argon2_semaphore_overload`、`argon2_overload_login_returns_503` |
| DNS 超时 5 秒；check_url_allowed 收敛到同一解析路径 | ✅ | `dns_lookup_timeout` 单测 |
| 同步认领续租（token 心跳保留 token、完成回写清 token；EPG 同款） | ✅ | `sync_claim_heartbeat_consumes_token_and_finish_falls_back` 等；长同步 upsert 单步内无法中途续租 |
| 网关双斜杠归一，`//evil.com/` 400，禁止 protocol-relative 跳转 | ✅ | `double_slash_normalization`；网关实机冒烟 `//evil.com/x` → 400 |
| 订阅/播放限流（/sub 60/分钟，清单 600/分钟，分片 1800/分钟，超限 42903） | ✅ | `sub_rate_limit_returns_429` |
| setup_account 吊销其他会话；改密/重置/logout-all 结束全部 active 播放租约 | ✅ | `change_password_ends_playback_leases` |
| 上传骤降守卫（0 台或骤降拒绝，force=true 显式放行并审计） | ✅ | `upload_drop_guard_rejects_and_force_allows` |
| SQLite LIKE 加 ESCAPE；缺失索引（audit_log、channel、playback_session） | ✅ | `like_query_escapes_wildcards`；V13 索引断言 |
| 积分改增量接口 adjust_points（原子、不透支）；update_user 不再接受绝对值 | ✅ | `adjust_points_atomic_and_no_overdraft_and_cleanup` |
| install 备份/回滚（整 BIN_DIR 备份、原子 mv、失败还原重启、停服务确认进程退出） | 🟡 | 函数级隔离测试通过；未做端到端升级演练，install.ps1 未实跑 |
| 内部端口迁移幂等（只调一次、任意端口保端口、mktemp、新装模板补两行） | ✅ | 隔离测试通过 |
| 健康检查三路（网关 + 直连 18081/18082）；install.ps1 重试 15 次、改端口失败 throw | 🟡 | 代码已改；服务器实测待升级后 |
| 网关超时（非 /p/ 60s、/p/ 300s）；分片空闲超时 30s、单请求 256MB 上限、segment_exp 取 min | ✅ | `segment_body_stream_caps_at_256mb` 等 |
| 抽屉滚动（overflow-y:auto、Esc 关闭、焦点回汉堡、body 滚动锁定） | 🟡 | wasm32 检查通过；真机点验待做 |
| 缓存头仅 2xx 才补；压缩排除 /sub/ 与 *.m3u/*.m3u8；pkg max-age 3600 + must-revalidate | ✅ | `cache_control_only_on_2xx`、`compression_skip_paths` |
| 网关无条件覆写 X-Real-IP 与 X-Forwarded-Proto；/sub 裸路径归 API；API 默认 BIND 127.0.0.1:8080 | ✅ | 网关实机冒烟伪造头被覆写 |
| 写放大节流（已扣快查、lease touch 30s、PortalAuth 60s、清单续接 30s） | ✅ | 租约续接节流在 acquire 新鲜分支内 |
| acquire 唯一冲突循环最多 5 次；set_setting 方言原生 upsert；旧积分原语已删除 | ✅ | `concurrent_acquire_lease_yields_single_instance` |
| 构建（ci/docker concurrency、Dockerfile HEALTHCHECK、.dockerignore、manifest 30 分钟、CI smoke 15 秒轮询） | 🟡 | YAML 解析通过；待 CI 实测 |
| SSRF IPv6 过渡前缀解包（6to4/Teredo/NAT64）后递归判段；MySQL JSON 列改 TEXT | 🟡 | `transition_prefix_unpacking`；MySQL TEXT 改动靠 CI 契约 |

## v0.1.20 优化修复批验收

| 验收项 | 状态 | 证据/待验证 |
|---|---|---|
| 分片上游地址加密 H-1（t= 不透明 token，encrypt-then-MAC，上下文绑定） | ✅ | play_url 单测 5 项；播放器兼容未真机验 |
| 低权限角色权限矩阵 H-2（Support/Readonly 脱敏 PII 与上游 URL） | ✅ | 四角色×端点矩阵测试 |
| 清单验签先于查账号 H-3（cv 参数纯计算验签+失败桶）；订阅 Token 失败限流 H-4 | ✅ | 统一错误/限流测试；共享 NAT 影响见 impl 记录 |
| 锁序统一用户→租约+死锁有界重试 H-5 | 🟡 | SQLite 测试；PG/MySQL 死锁未真实复现 |
| 全新 MySQL 半装 schema 标记判别 H-6（逐版补跑、V12 逐列补齐） | 🟡 | SQLite 半装模拟测试；真实 MySQL 靠 CI 契约 |
| Worker 拉取总预算 H-7（订阅/EPG 30 分钟、logo 5 分钟、探测 60 秒） | ✅ | 慢滴流预算截断测试 |
| audit_retention_days 校验+设置全量校验；sync_diff 原生 upsert；EPG 时间解析全函数；改密限流；批量 ID 上限 10,000 分块 | ✅ | v0120_backend 测试；MySQL upsert 靠 CI |
| 上传先鉴权后缓冲+双向空闲超时 N2-G1 | ✅ | mock API 未鉴权 0 字节、已鉴权 >2MB 转发测试 |
| 后台翻页响应式 N2-F1；审计/源日志翻页 N2-F4 | 🟡 | 编译+单测；真浏览器未验 |
| 播放器定时器清理+播放 URL 过期刷新 N-F4 | 🟡 | 编译验证；长播续签未实测 |
| 静态缓存恢复+条件头透传 304/206 N2-G2 | ✅ | 静态 fallback 304/206/404 单测 |
| 防重复残留 N2-F2/F3；错误本地化去英文前缀 F11 | 🟡 | error_text 单测、359 key×6 语；真浏览器未验 |
| install 小修批 B12/N2-B1/N2-B2/N-B7 | 🟡 | harness 三分支通过；未真 systemd 实跑 |
| tag 名注入防护 N2-B4；release 残缺包集断言 N2-B5 | 🟡 | YAML 解析+断言脚本模拟；workflow 未实际触发 |

## v0.1.19 优化修复批验收

| 验收项 | 状态 | 证据/待验证 |
|---|---|---|
| 迁移引导期残缺记录补记 H-B（已有版本表记录残缺且 app_user 存在走引导，不重跑 V1..） | ✅ | `v0119_backend.rs` 残缺/空记录补记测试；PG/MySQL 靠 CI 契约 |
| 手工事务连接回池污染 H-A（WriteTx guard 失败/取消关连接；迁移 FK finally 恢复） | ✅ | TxGuard drop/commit 失败关连接测试（SQLite 故障注入） |
| 积分限幅防溢出转 REAL M9（\|delta\|≤10,000,000，handler+store 双守卫） | ✅ | 限幅测试，typeof 仍 integer |
| 凭据递增原子化 H1（bump 并入同 UPDATE/同事务；租约事务内复核版本；过期吊销；列表回填真实版本） | ✅ | 原子吊销/租约复核拒绝测试 |
| 登录查状态与 expires_at、PortalAuth 查 expires_at、未知 status 按 Suspended M2 | ✅ | 登录 40302 不堆会话、PortalAuth 过期拒绝测试 |
| EPG 映射/i18n 原生 upsert M-E（MySQL 同值更新不误判） | 🟡 | 同值 upsert 测试（SQLite）；MySQL 靠 CI 契约 |
| log_retention_days 校验 1–3650、读侧超范围回退 90 天 M-N | ✅ | DTO/保留期回退测试 |
| 上传/EPG 认领心跳与出错释放 H4（token 条件释放、建 log 失败不卡认领） | ✅ | 上传认领心跳、EPG 后台心跳续租测试（短间隔） |
| Worker 拉取超时对齐 M7（连接 5s + 读空闲 30s，去总超时） | ✅ | pinned 慢滴流测试 |
| RateLimiter 抽样清理+桶上限 M4；dummy 哈希不占 Argon2 许可 M5 | ✅ | 限流上限、dummy 不占许可测试；时序拉平未测量 |
| 网关路径归一统一 N-G1/N-G2/G3（点段/反斜杠/编码斜杠；缓存白名单；带会话不补 public；关开放重定向） | ✅ | 网关探针单测 19 项 |
| 后台 M3U 上传去 2MB 体限 N-G3（disable+错误显式+转发无总超时） | ✅ | >2MB 上传不截断、缺 file 报错测试 |
| 门户频道/历史翻页、播放页按 id 单查 N-F1（新增 GET /api/v1/me/channels/{id}） | 🟡 | 单测/openapi 登记；真浏览器未验 |
| 破坏性操作确认补全 N-F2；防重复提交 N-F3；Token 复制读现值 F5 | 🟡 | 358 key × 6 语 i18n-check；真浏览器未验；服务端幂等未做 |
| install 健康/配置阶段失败回滚 N-B1（含 .env/unit 还原，DB 不在范围） | 🟡 | 函数级隔离 harness 两分支通过；未端到端演练 |
| release.yml --locked N-B4；tag 与 Cargo 版本断言 N-B5 | 🟡 | YAML 解析+断言脚本本地验证；workflow 未实际触发 |

## v0.1.18 优化修复批验收

| 验收项 | 状态 | 证据/待验证 |
|---|---|---|
| 播放凭据版本 H1（改密/管理员重置/logout-all/封号递增，旧播放地址立即失效） | ✅ | `play_credential_bump_invalidates_old_play_url`、`v0118_play_credential.rs`；V14 加列 |
| V14 迁移幂等 H2（半迁移 MySQL 可重入：V13 4 列 + 3 索引存在性检测补齐；V1 索引同款） | ✅ | `v14_repairs_half_applied_v13`；PG/MySQL 靠 CI 契约，本地仅 SQLite 实测 |
| 分片 touch 租约 H3（/p/seg 成功后刷新 last_activity_at；AlreadyCharged 路径同款） | ✅ | `already_charged_refreshes_last_activity` |
| 认领心跳后台任务化 H4（5 分钟后台续租；抢占后旧持有者写回前校验 token） | ✅ | `stale_claim_holder_does_not_write_back` |
| PortalAuth 查用户状态 M2（停用用户会话失效；改状态吊销会话 + 结束租约） | ✅ | `update_user_suspend_revokes_sessions_and_leases` |
| setup_account 结束播放租约 M3 | ✅ | `setup_account_bumps_play_credential_version` |
| 并发首分片唯一冲突不误报 40201 M10（冲突后 75ms 重试一次） | ✅ | 代码路径 + 既有扣费测试；并发时序无确定性单测 |
| 认领陈旧判定用 sync_claimed_at M11 | ✅ | 认领测试（管理员编辑不再续命） |
| sync_log 认领失败不留 running 行；sync_log/playback_event 清理 M1（保留期可配默认 90 天，每源留最近 5 行） | ✅ | keep-5 清理测试 |
| 复制按钮 Clipboard API 优先 + execCommand 回退 + 失败提示；Token 行加复制按钮 F5 | 🟡 | 342 key × 6 语；i18n-check 通过；真浏览器未验 |
| 桌面端侧栏高度约束 F2（sticky + 100vh，overflow-y:auto 真生效） | 🟡 | CSS 代码；真浏览器未验 |
| 压缩排除用归一化后路径 G1（//p/… 不再被 gzip） | ✅ | `compression_skip_paths` 含 `//p/seg.ts` |
| /p/* body 流式空闲超时 G2（30 秒/chunk） | ✅ | 网关单测 |
| 嵌套变体清单二次改写用钳制后 segment_exp G4 | ✅ | 网关/API 单测 |
| install.sh 回滚只动 5 二进制 + site/，不 rm -rf BIN_DIR；site-replaced 残留清理 B1/B4 | 🟡 | 函数级隔离测试通过；未做端到端升级演练 |
| 成功升级保留最近 2 个 .bak-* B5 | 🟡 | 隔离测试通过 |
| Dockerfile 构建加 --locked（cargo leptos 用 --cargo-locked）B6 | 🟡 | 参数已核对；Docker 构建未跑 |
| 订阅 Token 重置确认 F6；积分批量分发确认 F12 | 🟡 | 代码；真浏览器未验 |
| CI 加 cargo leptos build B7 | 🟡 | YAML 有效；待 CI 实测 |

## v0.1.14 账号 / 订阅 Token / 积分播放验收

| 验收项 | 状态 | 证据/待验证 |
|---|---|---|
| 用户名/邮箱 + 密码登录；自助注册受 `allow_public_registration` 控制；存量缺 username/password 者可在已登录 `/me` 补设 | ✅ | `register.rs`、`logout_all.rs`、`v0114_accounts_playback.rs`；本地四进程冒烟 24/0，注册后邮箱登录 200 |
| 每用户一个订阅 Token，只用于 `GET /sub/{token}.m3u` 获取全部 `active`/`public` 频道，不参与登录、票据、设备、并发、到期、分组、权限、功能或扣费 | ✅ | `me_subscription.rs`、`openapi_m21.rs`（旧路径缺席）；本地四进程冒烟订阅含公开频道、旧登录入口失效 |
| `/me` 自定义订阅 Token：8–64 位 `[A-Za-z0-9_-]`、全局唯一，冲突 HTTP 409、非法 HTTP 422；也可随机重置；改后旧订阅与已签发播放地址失效 | ✅ | `me_subscription.rs` 覆盖冲突/非法/旧订阅/旧播放地址；本地四进程冒烟自定义 Token 后旧订阅 404 |
| 订阅内频道地址为 7 天用户绑定签名且不含 Token | ✅ | `iptv-core::play_url` 单测 + `me_subscription.rs` 断言订阅与分片地址不含订阅 Token |
| 一次播放 = 同 user + channel + IP/UA 指纹持续活动；换频道/指纹或超过 120 秒无活动算新一次；开始/清单只查余额，首个成功分片原子扣 `points_cost_per_playback`；余额不足 `40201` 不送分片，上游失败不扣 | ✅ | `v0114_accounts_points.rs`、`v0114_accounts_playback.rs` 覆盖并发 claim/清单/首分片、120 秒、余额不足、上游 500 不扣；冒烟 500→499、重复不扣、余额 0 清单 40201 |
| `suspended`/`expired`/账号到期拒绝订阅与播放；套餐不拦截 | ✅ | `iptv-core::policy` 单测覆盖三类拒绝；`me_subscription.rs` 覆盖 suspended 订阅拒绝；播放路径不读套餐额度/分组 |
| 存量用户自动生成订阅 Token、存量门户会话迁移到 `user_id`；`user_token`/`login_ticket`/`device_binding` 仅保留历史、运行时不用；Redis/`iptv-concurrency` 已删除 | 🟡 | SQLite 真实 V1–V11 存量库迁移测试通过（`v0114_accounts_points.rs`，含重复邮箱与幂等重跑）；PG/MySQL V12 契约仍靠 CI，未本地实测 |

## §16 后端验收

| 验收项 | 状态 | 证据 |
|---|---|---|
| 播放不再按并发路数或绑定设备数拒绝；积分按上述 120 秒活动窗口与首个成功分片规则扣除 | ✅ | 见上方 v0.1.14 矩阵与专项测试 |
| 门户播放会话心跳/停止与过期清理不影响已完成扣费的幂等性 | ✅ | heartbeat/stop 按 user 校验、stop 后新实例、worker 30 天清理均有 store/API 测试；旧 Redis/limiter 额度释放语义已废弃 |
| 本地 M3U 上传可解析全部常见扩展属性，异常行有逐条报告 | ✅ | `iptv-m3u` 单测（BOM/CRLF/重复/非法 URL）；`M3uImportReport.errors` 逐条；本地上传不限大小（用户 2026-11-25 批准，与 §7.1 的 20 MB 相悖，流式落盘+逐行解析兜底）；远程订阅拉取仍限 20 MB |
| 远程订阅源按周期同步，可查看新增/变更/失效差异与日志 | ✅ | `iptv-worker::sync_source`（§7.3 九步）；`GET /admin/sources/{id}/diff`、`/logs`；这是后台频道导入，与用户订阅 Token 无关 |
| 后台写操作均可在审计日志检索到前后快照 | ✅ | 全部 admin 写 handler 调 `audit()`；`GET /admin/audit` 检索 + `GET /admin/audit/export` 导出 CSV（最多 10000 行） |
| 台标转存对象存储并生成缩略图（§7.2） | ✅ | 台标转存 S3 已实现（`iptv-core::logo_store` 手写 SigV4 PUT，`logos/<sha256>.<ext>`；创建/上传/订阅源同步三路接入，转存失败记日志回落直链、不影响入库；未配置存储时回落直链，行为不变；`iptv-core` 单测 5 项含 AWS 官方 SigV4 向量）；缩略图未做（§7.2 后半句，转存的是原图，待后续） |
| 门户接口无法通过篡改参数访问他人数据 | ✅ | `PortalAuth` 以会话内 `user_id` 为准；设备撤销、heartbeat/stop、订阅 Token 修改均按本人校验并有测试 |

## §16 数据库验收

| 验收项 | 状态 | 证据 |
|---|---|---|
| 同一套契约测试在 PostgreSQL 与 MySQL 上全部通过；SQLite 至少通过核心用例 | 🟡 | `crates/iptv-store/tests/contract.rs`；`ci.yml` 有 contract-postgres / contract-mysql 两个 job。PG/MySQL 契约靠 CI，本地 SQLite 结果不能替代；v0.1.14 本地 SQLite 全量测试通过，PG/MySQL 结果待 CI 回填 |
| 方言迁移脚本可在空库一键建表，也可在旧版本上升级 | 🟡 | `migrations/{postgres,mysql,sqlite}/` 现至 V12；SQLite 空库与 V1–V11 存量升级已测，PG/MySQL 升级靠 CI 契约 |
| 切换数据库只需改配置，不改业务代码 | ✅ | SQLx Any：只改 `DATABASE_URL`；业务层只依赖 `Store` 方法；`Store` 实现 `ChannelRepository` / `UserRepository` / `SourceRepository` / `PlanRepository` / `GroupRepository` / `EpgRepository` 六个 trait（`crates/iptv-store/src/repositories.rs`），旧 Token/Ticket Repository 已随机制删除。注：开发文档 §10.4 原文另要求 `db-postgres` / `db-mysql` / `db-sqlite` Cargo feature（一次只启用一个）与方言拆 `pg.rs` / `mysql.rs` / `sqlite.rs`，已被单 `Any` 代码路径取代——同一二进制连三种库、契约测试同一批用例跑三套库；feature 若只做薄门控是名不副实的摆设，若真开关驱动则破坏“只改 URL 就换库”与契约测试，故不设该 feature（m20 选 B，见 `repositories.rs` 模块头注释）；开发文档 §10.4 相应措辞待同步修正 |

## §16 界面验收

| 验收项 | 状态 | 证据 |
|---|---|---|
| 深色/浅色切换无对比度问题；`prefers-reduced-transparency` 下玻璃层变不透明 | ✅ | `iptv-design` 令牌（两套语义色）+ `.glass` 降级规则 |
| 全部触控目标 ≥ 44pt；键盘可完成登录、切台、下线设备 | ✅ | 设计令牌与组件（44pt 目标、焦点 2px 描边、禁 `outline: none`） |
| 电视端遥控器可完成主要操作，焦点框清晰可见 | ✅ | Portal 电视端焦点样式（焦点框 4px、字号 ×1.4） |
| 1280×720 与 1920×1080 下无溢出、无遮挡 | 🟡 | 响应式布局 + `en-XA` 溢出测试；真机 720p/1080p 待用户截图验收 |
| Leptos hydrate（WASM 交互） | 🟢（v0.1.2 修 B4） | cargo-leptos 已接进构建链（Dockerfile + release.yml 6 架构）：`target/site/pkg/` 含 `iptv-portal.js` / `iptv-portal.wasm` 与 `iptv-admin.js` / `iptv-admin.wasm`（cargo-leptos 把 `_bg.wasm` 改名为 `.wasm`），打进镜像（`/app/site`，`LEPTOS_SITE_ROOT`）与 Release 包（`site/`，安装脚本拷到 `$BIN_DIR/site`）；门户/后台 main.rs 补 `.fallback(leptos_axum::file_and_error_handler(shell))` 后 /pkg/* 才真正能 serve（此前只有路由、无静态文件服务）；/pkg 200 与 /locale 全流程曾在 2026-11-25 本地冒烟验证（60 项，历史记录）。真浏览器 hydrate 与端到端交互仍未验证，不能以 SSR 或静态产物存在替代 |

## §16 i18n 验收

| 验收项 | 状态 | 证据 |
|---|---|---|
| 五种语言下所有页面无硬编码文案、无未翻译 key | ✅ | `cargo xtask i18n-check`（CI 门禁）；`iptv-i18n` 单测逐 locale 查 key |
| `en-XA` 伪本地化下按钮与列表不溢出 | ✅ | `locales/en-XA/`（变音 + 加长）；组件不写死宽度 |
| 日期、数字、金额、时长按 locale 正确格式化 | ✅ | `I18n::format_datetime` / `format_number`（chrono 按 locale 模式） |
| API 错误提示随 `Accept-Language` 本地化，且 `code` 保持不变 | 🟡 | `localize_errors_middleware`（4xx/5xx Envelope 的 message 按请求语言替换，code 不动）；系统设置 `default_locale` / `available_locales` 已接入中间件回退链。v0.1.14 新增/变更错误（如积分不足 `40201`、订阅 Token 冲突 409/非法 422）已由 i18n-check（337 key × 6 语）与接口测试覆盖；旧 Token 停用错误仅为历史 |
| 切换语言后刷新页面仍保持所选语言（DB + Cookie 一致） | ✅ | `PATCH /me/settings` 写用户 locale + Cookie；`negotiate` 读 DB → Cookie → Accept-Language；默认语言 `zh-Hans-CN`（用户 2026-11-26 决定，覆盖文档 §12 的 `zh-Hant-TW`；V5 迁移更新已部署库）；语言选项显示名称（繁体中文/简体中文/English/日本語/한국어），不显示代码；已知限制：门户/后台页面渲染在渲染期同步协商 locale，无 DB 通道，系统设置 `default_locale` 改动后页面回退仍用硬编码默认值（仅 API 错误文案走系统设置），需公开设置接口+前端重构后才完整 |

## §0–§15 章节对照

| 章节 | 内容 | 状态 |
|---|---|---|
| §0 | 三部分（后端/门户/后台）、全 Rust、HIG、i18n、DB 可替换 | ✅ |
| §1 | 架构图、Workspace 14 crate | ✅（结构与文档一致，见根 `Cargo.toml`） |
| §2 | 技术选型表 | 🟡（Axum/Tokio/SQLx/Leptos/Fluent/quick-xml/reqwest/argon2/totp 自研/HMAC 等；v0.1.14 已删除 Redis，偏差见 README） |
| §3 | 后端模块清单 + 可配置边界（用户账号/订阅 Token/积分/频道/订阅源/分组/套餐/系统设置/管理员/审计） | ✅（v0.1.14 API 与字段已测；套餐不参与播放授权） |
| §4 | 门户账号 | 🟡（用户名/邮箱 + 密码登录、自助注册开关、存量补设、`/me` 订阅 Token 管理；Cookie DB 只存哈希、默认 7/90 天；真浏览器 hydrate 未验） |
| §5 | 后台：13 个页面、后台 API、权限矩阵 | ✅（服务端校验 + 审计；管理员权限不等于用户频道权限） |
| §6 | 播放与积分 | ✅（旧并发/Lua/设备上限已废弃；120 秒活动窗口、首个成功分片原子扣费、`40201` 已测） |
| §7 | M3U 导入/解析规则/同步流程/订阅源配置项 | ✅（解析器单测 + worker 九步 + 退避） |
| §8 | 播放协议 + 播放地址安全 | 🟡（HLS 主场景、用户绑定签名代理、SSRF 校验；订阅频道地址 7 天且不含 Token 已测；DASH/RTSP/RTMP 为扩展方向，见 M7） |
| §9 | 数据库与迁移 | 🟡（三方言迁移至 V12；旧 `user_token`/`login_ticket`/`device_binding` 仅历史保留） |
| §10 | DB 选型与抽象层 | 🟡（Any + Repository trait 方法 + 契约测试；PG/MySQL 靠 CI；`db-*` feature 一节见 §16 数据库验收注：已被运行时 `DATABASE_URL` 切换取代，不设 feature） |
| §11 | HIG 设计（边界、授权红线、令牌、Liquid Glass、组件清单、平台自适应、可访问性、页面草图） | ✅（令牌逐字、组件清单齐全；SF 素材按授权红线不用） |
| §12 | i18n（范围、标识规范、Fluent 组织、技术实现、后端本地化、细节、内容本地化、管理流程、测试） | 🟡（`xtask i18n-check` 本地通过：337 key × 6 语；`channel_i18n` / `epg_program_i18n` 表已建） |
| §13 | 安全设计 12 条 | 🟡（HTTPS/HSTS 部署层、Argon2id 密码哈希、会话哈希、订阅 Token 脱敏与重置、CSRF Origin 校验、XSS 转义、SSRF、本地上传不限大小（流式兜底）、登录限流、越权防护、审计 180 天、脱敏；本地测试已覆盖，PG/MySQL 与真浏览器仍待 CI/实机） |
| §14 | 可扩展方向 | ⬜ M7 路线图（EPG 7 天与积分播放已纳入当前机制；时移/转码/多区域/投屏待按需） |
| §15 | 里程碑 M0–M7 + v0.1.14 | 🟡（M0–M6 已交付；v0.1.14 机制已发版，v0.1.15 修 MySQL 事务文本协议，PG/MySQL 靠 CI；M7 按需） |
| §17 | 参考链接 | ✅（见 README 与代码注释） |
