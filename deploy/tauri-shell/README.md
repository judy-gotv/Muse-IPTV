# Muse-IPTV Tauri 壳（模板，未纳入发布）

作者: Passwd Word

这是开发文档 §2 跨端壳的模板，不是可直接构建的工程（B-L14 审计
确认）：当前只有 `tauri.conf.json` 与 `src-tauri/main.rs`，缺少
`src-tauri/Cargo.toml`、图标 `icons/icon.png` 与前端产物目录
`portal-dist/`，CI / Release / Docker 均不构建它，发布包不含桌面壳。

要真正构建需先补齐：

1. `src-tauri/Cargo.toml`（tauri 2 依赖，`tauri.conf.json` 的
   `version` 须与根 `Cargo.toml` workspace 版本一致，CI 一致性
   校验会断言这一点）。
2. 图标：`src-tauri/icons/icon.png` 等各平台图标。
3. 前端产物：把门户构建产物放到 `portal-dist/`（或改
   `tauri.conf.json` 的 `frontendDist` 指向实际产物），开发时
   `devUrl` 指向本机门户 `http://127.0.0.1:8081`。
4. 安装 Tauri CLI 与系统依赖后 `cargo tauri build`。

补齐前不要把本目录当作已交付的桌面端。
