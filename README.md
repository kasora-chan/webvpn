# WebVPN (v3.0)

基于 Go + SQLite 构建的多协议 Web 安全访问网关与 HTTP/HTTPS 反向网页代理。内置 **HTTP/HTTPS 网页代理重写引擎**、**Web SSH（xterm.js + SCP 文件管理）**、**Web VNC（noVNC）** 与 **Web RDP（托管 WebRDP）**，并提供按 **Profile** 隔离的上游代理、Cookie Jar 与 Ed25519 SSH 密钥管理。

---

## 核心功能

### 1. 多协议统一入口与管理面板
- **统一地址栏（Omnibox）**：支持直接输入 `https://`、`http://`、`ssh://`、`vnc://`、`rdp://` 目标地址（主页按 `/` 快速聚焦地址栏），支持续接上次网页会话。
- **常用服务推荐（书签）**：支持保存各协议快捷入口、目标参数、关联 Profile、自定义标识颜色及可选凭据，一键直连。
- **访问历史记录**：仅记录通过主页地址栏直接发起的访问（最多保留最近 200 条），页面内跳转不会污染历史记录。
- **安全访问控制**：支持全局访问密码保护（SHA-256 摘要校验，`wp_auth` Cookie 7 天有效），默认禁用搜索引擎收录（`/robots.txt`）并拦截常见恶意爬虫 User-Agent。

### 2. HTTP / HTTPS 反向网页代理与重写引擎
- **服务端重写**：自动重写 HTML 属性（`href`、`src`、`action`、`formaction`、`poster`、`data`、`srcset`）、`<meta http-equiv="refresh">`、`<script type="importmap">`、CSS（`url()`、`@import`）、`location` 引用及 `Location`/`Refresh` 响应头；剥离 `Content-Security-Policy`、`X-Frame-Options`、`Strict-Transport-Security`、`integrity`、`crossorigin`、`nonce` 等限制头与属性。
- **客户端运行时 Hook（`static/hook.js`）**：拦截 `fetch`、`XMLHttpRequest`、`WebSocket`、`EventSource`、`window.open`、`navigator.sendBeacon`、`History.pushState/replaceState`、`FontFace` 以及 `MutationObserver` 动态 DOM 与 `Element.setAttribute`，保障现代 SPA 与异步接口正常运行。
- **流式透传与边缘缓存**：HTML 超过 2 MB 或 JS/CSS 超过 4 MB 时自动切换流式透传；静态子资源提供内存边缘缓存（TTL 4 小时）。
- **WebSocket 双向隧道**：支持代理页面内的 `ws://` / `wss://` 握手升级与双向透明转发，并在握手阶段自动注入对应 Profile 的匹配 Cookie。
- **跳过上游证书校验**：支持通过 `Disable SSL Verify` 选项（或 `__wp_insecure=1` / `X-WP-Insecure: 1`）访问自签名或内部 HTTPS 服务。

### 3. Profile 多环境隔离
- 系统内置不可删除的 `default` Profile，支持自由创建和删除多个独立 Profile（名称支持字母、数字、`.`、`_`、`-`，1–64 位）。
- **独立上游代理**：每个 Profile 可配置为直连，或绑定独立的 `http://`、`https://`、`socks5://`、`socks5h://` 上游代理（支持带用户名密码）。HTTP/HTTPS、WebSocket 与 SSH 连接均自动按当前 Profile 代理路由。
- **隔离 Cookie Jar**：服务端 `Set-Cookie` 与前端 `document.cookie`（经由 Hook 虚拟化并同步到后端）均按 Profile 和站点隔离持久化至 SQLite。在 **Profile 管理** 页面可按站点检索、手动增删改查或清空 Cookie。
- **独立 SSH 密钥对**：每个 Profile 自动生成一组 Ed25519 SSH 密钥对，支持在线复制公钥、下载 `.pub`、重新生成，并提供公开端点 `GET /ssh/cert/<profile_name>` 配合一键 `curl` 命令部署到目标服务器 `~/.ssh/authorized_keys`。

### 4. Web SSH 终端与 SCP 文件浏览器
- 基于 `xterm.js` + `addon-fit` 提供 `xterm-256color` 交互式 PTY 终端（`/ssh/`），支持自适应窗口大小与通过 Profile 上游代理连接。
- 支持三种认证模式：
  - **自动**：优先尝试 Profile Ed25519 公钥认证，失败后回退密码 / Keyboard-Interactive 认证；
  - **仅 Profile 证书**：仅使用当前 Profile 的私钥；
  - **密码认证**：支持在连接时或控制面板保存主机凭据至 SQLite。
- **SCP 文件浏览器**：当通过 Profile 公钥认证或已保存凭据登录时自动启用右侧文件面板，支持目录浏览（`LC_ALL=C ls -la`）、路径跳转、双击文件 SCP 下载以及点击/拖拽文件 SCP 上传。

### 5. Web VNC 与 Web RDP 远程桌面
- **Web VNC（`/vnc/`）**：内置 `noVNC` 前端与二进制 WebSocket-TCP 隧道（`/vnc/ws`），默认端口 `5900`，支持适配/1:1 缩放切换、`Ctrl+Alt+Del`、双向剪贴板同步、全屏以及密码认证。
- **Web RDP（`/rdp/`）**：内置 `WebRDPManager` 自动启动并守护 `webrdp` Node.js 子服务（基于 HTML5 Canvas + Socket.IO + WASM RLE 解码），默认端口 `3389`，支持 Windows / xrdp 桌面及域账号（`DOMAIN\user`）连接；也可通过 `WEBRDP_URL` 接入外部独立部署的 WebRDP 实例。

> **代理路由说明**：HTTP/HTTPS、WebSocket 与 SSH 会遵循所选 Profile 的上游代理设置；VNC 与 RDP 目前由服务端直连目标主机的 TCP 端口。

---

## 快速开始

### 方式一：Docker Compose（推荐）

仓库根目录已提供 [`Dockerfile`](Dockerfile) 与 [`docker-compose.yml`](docker-compose.yml)：

```bash
# 可选：自定义初始端口与访问密码（docker-compose.yml 中默认 PORT=8787, PASSWORD=webvpn123）
export PORT=8787
export PASSWORD=your_strong_password

docker compose up -d --build
```

启动后访问 `http://localhost:8787`（默认密码见启动时的 `PASSWORD` 设置，数据持久化在 Docker Volume `webvpn_data` 中）。

### 方式二：Docker 单容器运行

```bash
docker build -t webvpn .
docker run -d \
  --name webvpn \
  --restart unless-stopped \
  -p 8787:8787 \
  -e PORT=8787 \
  -e PASSWORD=your_strong_password \
  -v webvpn_data:/app/data \
  webvpn
```

### 方式三：本地源码编译运行

#### 环境要求
- **Go**: `1.25+`（因依赖 `github.com/mattn/go-sqlite3`，编译需开启 `CGO_ENABLED=1` 并具备 `gcc` 等 C 工具链）
- **Node.js**: `>= 20`（运行内置 WebRDP 网关需要）

#### 构建与启动

```bash
# 1. 构建 WebRDP 前端资源并安装依赖（若需使用 /rdp/*）
cd webrdp
npm ci
npm run build
cd ..

# 2. 编译 Go 主程序
CGO_ENABLED=1 go build -o webvpn .

# 3. 启动服务（不设置 PASSWORD 则默认无登录门禁）
PORT=8787 PASSWORD=webvpn123 ./webvpn
```

---

## 环境变量说明

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` | `8787` | 服务监听端口（**仅首次初始化数据库时读取并持久化到 SQLite**，后续修改请前往 `/setting/` 页面） |
| `PASSWORD` | `""`（空，docker-compose 默认 `webvpn123`） | 访问门禁密码（**仅首次初始化数据库时读取并以 SHA-256 持久化**，留空表示不启用密码；后续可在 `/setting/` 修改或关闭） |
| `DATA` | `./data`（Docker 中为 `/app/data`） | SQLite 数据库（`webvpn.db`）存储目录 |
| `RESOURCE` | `.`（Docker 中为 `/app/resource`） | 资源目录，包含 `static/`、`templates/` 及可选 `webrdp/`（亦兼容 `ASSET_DIR`） |
| `WEBRDP_PORT` | `14200` | 内置托管 `webrdp` 子进程的本地监听端口（仅在未设置 `WEBRDP_URL` 时生效） |
| `WEBRDP_URL` | `""` | 外部 WebRDP 服务地址（如 `http://127.0.0.1:4200`）；设置后不再由 Go 拉起内置 Node.js 子进程 |
| `WEBRDP_LOG_LEVEL` | `INFO` | 传递给 `webrdp` 的日志级别 |

---

## 路由与使用说明

### 管理页面
- `/` 或 `/__wp/home`：主页控制台（多协议地址栏、常用推荐、访问历史）
- `/profile/` 或 `/profile/<name>`：Profile 管理（代理设置、SSH 公钥管理、站点 Cookie 管理）
- `/setting/`：控制面板（密码修改、Profile 增删、端口配置、路径信息查看）

### HTTP / HTTPS 代理 URL 格式
- 规范路径：`/https/<host>/path`、`/http/<host>/path`
- 快捷入口（自动 302 跳转至规范路径）：
  - `/?url=https://example.com`
  - `/p/https://example.com`
  - `/https://example.com`
  - `/example.com/path`
- 常用控制参数 / 请求头：
  - `__wp_profile=<name>` 或请求头 `X-WP-Profile: <name>`：指定本次访问使用的 Profile（同时更新 `wp_profile` Cookie）
  - `__wp_insecure=1` 或请求头 `X-WP-Insecure: 1`：跳过上游 HTTPS TLS 证书校验（同时更新 `wp_insecure` Cookie）

### 远程协议入口
- **SSH**：`/ssh/` 或 `/ssh/<host>?port=22&user=root&profile=default`
  - 公钥公开下载端点：`GET /ssh/cert/<profile_name>`（免鉴权，便于目标主机直接执行 `curl` 写入 `~/.ssh/authorized_keys`）
- **VNC**：`/vnc/` 或 `/vnc/<host>?port=5900`
- **RDP**：`/rdp/` 或 `/rdp/host/<host>?port=3389&user=Administrator&domain=CORP`

---

## 目录结构

```text
.
├── main.go               # 主入口、HTTP/HTTPS 代理、HTML/CSS/JS 重写、WebSocket 隧道、鉴权
├── api.go                # /__wp/api/* 内部管理 REST API
├── store.go              # SQLite (webvpn.db) 表结构迁移与持久化层
├── assets.go             # 模板与静态资源加载器（基于 mtime 缓存热重载）
├── proxy_dialer.go       # HTTP/HTTPS/SOCKS5/SOCKS5h 客户端池与 TCP 代理拨号
├── ssh.go                # WebSSH PTY 终端、ls -la 解析与 SCP 上传/下载
├── vnc.go                # VNC 路由与二进制 WebSocket-TCP 隧道
├── rdp.go                # WebRDPManager（Node.js 子进程守护与反向代理）
├── templates/            # HTML 页面模板（home, profile, setting, ssh, vnc, auth, nav）
├── static/               # 前端运行时 Hook (hook.js) 与 xterm / noVNC 静态依赖
├── webrdp/               # 集成改造的 WebRDP Node.js 子服务
├── main_test.go          # 代理与重写核心单元测试
├── integration_test.go   # HTTPS、Cookie 隔离与 SSH/SCP 集成测试
├── Dockerfile            # 多阶段容器构建镜像（Go + Node.js）
└── docker-compose.yml    # Docker Compose 部署编排
```

---

## 运行测试

```bash
# Go 单元测试与集成测试
go test ./...

# WebRDP 子服务 Lint 与单元测试
cd webrdp
npm run lint
npm test
```
