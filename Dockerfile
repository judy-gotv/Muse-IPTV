# Muse-IPTV 全 Rust 播放平台 — 多架构镜像（amd64 / arm64）
# 作者: Passwd Word
# 构建：docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/judy-gotv/muse-iptv:latest .
# B-L9: base images pinned by digest (tag is documentation; bump
# digest deliberately, floating tag alone can change under a release).
FROM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder
# B42-L19: per-architecture cache-mount ids (amd64/arm64 legs
# previously shared registry/git cache ids on one builder).
ARG TARGETARCH
WORKDIR /app
# L14: toolchain file first (changes rarely), then the tool-install
# layers below, and only then the source tree. Previously COPY of
# the whole source came first, so any source change invalidated the
# cargo-leptos/wasm-bindgen-cli install layer and every release
# reinstalled the tools from scratch.
COPY rust-toolchain.toml ./
# B4：hydrate 产物——装 wasm 目标 + cargo-leptos，先构建 portal/admin 的
# 前端（target/site-portal|site-admin/pkg/iptv-portal.js +
# iptv-portal.wasm、iptv-admin.js + iptv-admin.wasm）与服务端二进制（编译时烘入
# LEPTOS_OUTPUT_NAME，见 crates/*/Cargo.toml 的 [package.metadata.leptos]），
# 再构建其余三个二进制。没有这一步，shell 引用的 /pkg/*.js 全是 404，
# 语言切换与全部 WASM 交互都是死的（v0.1.1 现场复现）。
# 工具链须 ≥1.97（cargo-leptos 0.3.12 的 cargo-util-schemas 0.14.3 要
# 1.97），rustc 1.89 下编译失败 exit 101（v0.1.2 首建全红）；构建命令
# 用 --cargo-locked / --locked 锁定 Cargo.lock，避免日后依赖再抬
# MSRV 又红（v0.1.18：此前只有 cargo install 一行用了 --locked，
# 三条构建命令都没加，注释声称的锁定并不成立；cargo leptos build
# 本身不接受 --locked，须用它自己的 --cargo-locked 透传，见 --help）。
# 版本见 rust-toolchain.toml（基础镜像 rust:1.100-bookworm 与之对应）。
# B5（2026-11-26，用户选方案 B）：cargo-leptos 找不到 PATH 上的 wasm-bindgen
# 时会下载预编译二进制，wasm-bindgen 0.2.130 的预编译版要求 GLIBC_2.38，
# 而 bookworm 只有 glibc 2.36，cargo leptos build 在前端收尾阶段 exit 1，
# 两个 Docker run（main/tag）都红在 build-push（v0.1.2 第 80 轮定位）。
# cargo-leptos 0.3.12 的 Exe::get 优先用 PATH 上的 wasm-bindgen（which），
# 找到就不再下载。于是先从源码装 wasm-bindgen-cli（版本须与 Cargo.lock 里
# 的 wasm-bindgen 0.2.130 一致），编出来的二进制链接本机 glibc 2.36，
# 不再碰预编译包。代价：构建变慢，arm64 在 QEMU 下从源码编译更慢。
# 不用 --locked：wasm-bindgen-cli 发布包里没有 Cargo.lock，--locked 会报错。
# B6（2026-11-27，v0.1.4 Docker(main) #28 定位）：cargo-leptos 在 release 构建
# 后对每个前端包跑 wasm-opt（front.rs:314，`if proj.release`），而 Exe::get
# 优先用 PATH 上的 wasm-opt（which），找不到才下载 Binaryen 预编译包。
# amd64 能下到 version_123 的 x86_64 包，arm64（QEMU 下）在下载 version_123
# 的 aarch64 包（binaryen-version_123-aarch64-linux.tar.gz，96MB，资产本身
# 存在）时失败，exit 1，构建在 Dockerfile:29 第一个 cargo leptos build 即
# 红，根本没到推送阶段；与并发推送/manifest 冲突无关。修法同 B5：构建器里
# apt 装 binaryen（bookworm 自带 wasm-opt，-Oz 等优化参数版本无关），让
# cargo-leptos 直接用 PATH 上的 wasm-opt，不再下载。
# B-L9: apt packages are not version-pinned (bookworm point updates
# drop old .deb versions, a pin would break rebuilds); base digest
# above is the reproducibility anchor.
RUN apt-get update && apt-get install -y --no-install-recommends binaryen \
    && rm -rf /var/lib/apt/lists/* && wasm-opt --version
# B37-L10/B42-L19: cargo registry/git cache mounts (per-arch
# ids) so source-only changes do not re-download dependencies.
# Honest scope: without a target cache this only saves the
# download; the build step below mounts target as well.
RUN --mount=type=cache,id=cargo-registry-$TARGETARCH,target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-git-$TARGETARCH,target=/usr/local/cargo/git \
    rustup target add wasm32-unknown-unknown \
    && cargo install cargo-leptos --version "=0.3.12" --locked \
    && cargo install wasm-bindgen-cli --version "=0.2.130"
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY xtask ./xtask
COPY locales ./locales
COPY migrations ./migrations
# B42-L19: target cache mount (per-arch id) so a source-only
# change does not recompile every dependency; the /out copy
# must live in the same RUN, since a cache mount's contents
# are not visible to later layers.
RUN --mount=type=cache,id=cargo-registry-$TARGETARCH,target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-git-$TARGETARCH,target=/usr/local/cargo/git \
    --mount=type=cache,id=cargo-target-$TARGETARCH,target=/app/target \
    cargo leptos build --release --cargo-locked -p iptv-portal \
    && cargo leptos build --release --cargo-locked -p iptv-admin \
    && cargo build --release --locked -p iptv-api -p iptv-worker -p iptv-gateway \
    && mkdir -p /out /out/site/pkg \
    && cp target/release/iptv-api target/release/iptv-worker target/release/iptv-portal target/release/iptv-admin target/release/iptv-gateway /out/ \
    && cp target/site-portal/pkg/* target/site-admin/pkg/* /out/site/pkg/ \
    && for f in iptv-portal.js iptv-portal.wasm iptv-admin.js iptv-admin.wasm; do test -f "/out/site/pkg/$f" || { echo "missing /out/site/pkg/$f"; exit 1; }; done \
    && ls -la /out && ls -la /out/site/pkg/
# 五个二进制 + 前端 site 目录（两项目各用各的 site-root，见各包 Cargo.toml
# 的 [package.metadata.leptos]，这里把两边的 pkg/ 合并成一个 site/ 供运行时
# LEPTOS_SITE_ROOT 指向；直接 COPY target/site 会丢其中一个项目，见 B4）。
# B-L9/B-H1: assert the merged site really has both js + both wasm
# under their real names; a silent empty merge would ship SSR-only.

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
# B42-L18: tzdata so TZ=Asia/Shanghai etc. actually resolve
# (bookworm-slim ships without it; logs/EPG times fell back
# to UTC silently).
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates sqlite3 wget tzdata && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /out/iptv-api /usr/local/bin/iptv-api
COPY --from=builder /out/iptv-worker /usr/local/bin/iptv-worker
COPY --from=builder /out/iptv-portal /usr/local/bin/iptv-portal
COPY --from=builder /out/iptv-admin /usr/local/bin/iptv-admin
COPY --from=builder /out/iptv-gateway /usr/local/bin/iptv-gateway
# B4：前端 hydrate 产物（/app/site/pkg/*.js），portal/admin 由 LEPTOS_SITE_ROOT 指向它。
# builder 已把两项目的 pkg/ 合并到 /out/site/pkg/（见上）；/app/target/site 不存在
# （两项目 site-root 各为 target/site-portal 与 target/site-admin），直接 COPY 它会在
# buildx 算缓存键时报 "/app/target/site": not found（v0.1.2 Docker(tag) 实测）。
COPY --from=builder /out/site /app/site
COPY deploy/entrypoint.sh /entrypoint.sh
COPY deploy/healthcheck.sh /healthcheck.sh
RUN chmod +x /entrypoint.sh /healthcheck.sh
VOLUME ["/app/data"]
ENV DATABASE_URL=sqlite:///app/data/iptv.db
ENV BIND_ADDR=0.0.0.0:8080
ENV GATEWAY_BIND_ADDR=0.0.0.0:8081
ENV LEPTOS_SITE_ROOT=/app/site
ENV MODE=all
# 对外只暴露网关一个端口 :8081；API :8080 与门户/后台内部门口 :18081/:18082 不对外。
EXPOSE 8081
# B-M12: health probes gateway + portal + admin direct (MODE=all);
# gateway-only probing hid a dead portal/admin/worker. Worker has
# no HTTP port: entrypoint supervision exits the container if any
# of the five processes dies. (Runtime image has wget, no curl.)
# M10: assert the body, not just HTTP 200 -- the API healthz
# returns 200 with "status":"degraded" when the DB is broken, and
# a status-code-only probe reported such a container healthy.
# L9: gateway port follows GATEWAY_BIND_ADDR (see
# deploy/healthcheck.sh; portal/admin stay 18081/18082).
# L2: the probe branches on MODE, so single-service containers
# are probed on their own route instead of the MODE=all trio.
HEALTHCHECK --interval=30s --timeout=15s --start-period=20s --retries=3 \
  CMD ["/healthcheck.sh"]
ENTRYPOINT ["/entrypoint.sh"]
