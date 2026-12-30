# SPEAR 内网穿透服务技术架构说明文档

**版本**：v1.0  
**所属组织**：AsyncLab
**公网入口域名**：`*.spear.asynclab.top`  
**统一身份认证**：AEGIS（自部署 Casdoor OIDC 实例，`aegis.asynclab.top`）

## 1. 系统总览

**SPEAR** 是面向实验室内部开发与测试场景的内网穿透服务，基于 `frp` 协议构建，采用**控制面与数据面分离**架构。系统由三个独立角色组成：

| 组件角色 | 部署形态 | 核心职责 | 信任边界 |
| :--- | :--- | :--- | :--- |
| **服务端（Control Plane）** | Go 单二进制（`spear-server`） | 对接 AEGIS OIDC 登录；管理用户凭证配额、签发与吊销；提供 Web 控制台与配置下发；响应出口端凭证核验并推送吊销事件 | 持有 Ed25519 签名私钥与数据库唯一真相源（Source of Truth） |
| **出口端（Data Plane）** | Caddy + Go 单二进制（`spear-exit`） | 承接公网 HTTPS 流量与通配符 TLS 终止；内嵌 `frp/server` 隧道引擎与进程内策略插件，负责离线验签、租约控制、策略拦截、在线状态复核与断连控制 | 不接触用户身份与 AEGIS，仅持有 Ed25519 公钥与节点通信密钥 |
| **客户端（Client）** | 官方原生 `frpc` | 运行于成员本地设备，依据 `frpc.toml` 声明本地目标服务、期望子域名与凭证，主动建立出站隧道 | 完全不可信（Untrusted），所有连接与代理参数均须在出口端校验 |

### 核心设计原则

1. **控制面与数据面解耦**：身份认证、配额管理和凭证生命周期全部收敛于服务端；出口端专注流量转发与无状态/轻状态校验，不直接依赖 AEGIS，支持按需水平扩展多个出口节点。
2. **单二进制极简部署**：出口端将 `github.com/fatedier/frp/server` 作为 Go 依赖直接嵌入 `spear-exit` 单一进程，与进程内插件处理器、内存状态管理器和内部控制接口共享同一生命周期，节点仅需部署 `Caddy + spear-exit`。
3. **两级校验模型**：出口端先使用 Ed25519 公钥执行本地离线验签与过期校验（拦截所有伪造与过期请求），再通过内部接口向服务端确认凭证的实时吊销状态。
4. **原生客户端零侵入**：成员端直接使用官方 `frpc`，无需安装或维护定制客户端，通过标准配置模板即可接入。

## 2. 总体架构与核心数据流

### 2.1 部署与组件拓扑

```mermaid
graph TB
    User["实验室成员 (浏览器)"]
    Client["用户设备 (原生 frpc)"]
    PublicUser["公网访问者 (HTTPS)"]

    subgraph ControlPlane["控制面 (服务端节点)"]
        AEGIS["AEGIS (Casdoor OIDC)"]
        Server["spear-server (Web + API)"]
        ServerDB[("SQLite / PostgreSQL")]
    end

    subgraph DataPlane["数据面 (公网出口节点)"]
        Caddy["Caddy (通配符 TLS *.spear.asynclab.top)"]
        subgraph SpearExit["spear-exit (Go 单二进制)"]
            FRPS["内嵌 frp/server.Service"]
            Plugin["进程内插件处理器 (Login / NewProxy / Ping)"]
            AdminAPI["内部控制接口 (吊销推送接收)"]
            MemState[("内存状态 (租约表 + 吊销缓存)")]
        end
    end

    User -->|"1. OIDC 登录"| AEGIS
    User -->|"2. 管理凭证与获取配置"| Server
    Server <--> ServerDB

    Client -->|"3. 建连与心跳 (TCP/TLS :7000)"| FRPS
    FRPS <-->|"4. 本地环回 HTTP Plugin"| Plugin
    Plugin <--> MemState
    AdminAPI <--> MemState
    Plugin -->|"5. HTTPS 核验 (HMAC)"| Server
    Server -.->|"6. 凭证吊销推送"| AdminAPI

    PublicUser -->|"7. HTTPS 请求 xxx.spear.asynclab.top"| Caddy
    Caddy -->|"8. 反代至 vhostHTTPPort"| FRPS
    FRPS -->|"9. 隧道转发"| Client
```

### 2.2 隧道生命周期时序

```mermaid
sequenceDiagram
    autonumber
    participant C as frpc (客户端)
    participant E as spear-exit (出口端)
    participant S as spear-server (服务端)

    C->>E: Login (user=tid, metas.token=spear_...)
    E->>E: 1. Ed25519 公钥验签 + 校验 exp + 校验 user==tid
    E->>E: 2. 检查本地吊销缓存与内存租约表 (单连接约束)
    E->>S: POST /internal/v1/tokens/verify (tid, HMAC 签名)
    S-->>E: 200 OK (active) 或 403/404 (revoked / not_found)
    E->>E: 3. 写入内存租约 tid -> run_id (TTL=90s)
    E-->>C: Login Success

    C->>E: NewProxy (type=http, subdomain=demo)
    E->>E: 4. 校验租约、协议白名单、域名格式、保留字与 Proxy 上限
    E->>E: 5. frp/server 原生路由表校验子域名唯一性
    E-->>C: Proxy Ready

    loop 每 30 秒心跳周期
        C->>E: Ping (run_id)
        E->>E: 6. 校验 exp 与本地吊销缓存 (缓存过期则回源核验)
        alt 凭证有效
            E->>E: 续期租约 TTL=90s
            E-->>C: Pong (Allow)
        else 凭证过期或已吊销
            E->>E: 删除租约并拒绝心跳 (或主动关闭底层连接)
            E--xC: 终止控制连接与关联隧道
        end
    end
```

## 3. 凭证体系与内部通信协议

### 3.1 凭证格式规范（Ed25519 签名 Token）

SPEAR 凭证采用 **结构化 Payload + Ed25519 数字签名** 格式，总长度约 150 字符，适合直接写入配置文件：

```text
spear_<base64url(payload_json)>.<base64url(ed25519_signature)>
```

`payload_json` 为紧凑 JSON，字段定义如下：

| 字段 | 类型 | 必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `v` | int | 是 | 凭证协议版本号，当前为 `1` |
| `kid` | string | 否 | 密钥标识（Key ID），用于多公钥平滑轮换 |
| `tid` | string | 是 | 凭证唯一 ID（UUIDv7），同时作为 `frpc` 的 `user` 标识 |
| `iat` | int64 | 是 | 签发时间（Unix 秒级时间戳） |
| `exp` | int64 | 是 | 过期时间（Unix 秒级时间戳） |
| `max_p` | int | 否 | 单凭证允许同时开启的最大 Proxy 数量（默认 `3`） |

**签发与验签流程**：
- **签发（服务端）**：构造 `payload_json` 并做无填充 Base64URL 编码，拼接前缀得到待签字符串 `spear_<base64url(payload_json)>`，使用 Ed25519 私钥计算 64 字节签名，拼接 `.` 与签名 Base64URL 编码后一次性返回给用户。
- **验签（出口端）**：按 `.` 拆分凭证，使用对应 `kid` 的 Ed25519 公钥对前半段执行签名验证；验签通过后再解析 JSON 并校验 `exp > now()` 与 `tid == content.user`。任何篡改字段或随机伪造的凭证均在本地直接拒绝，不会触发服务端查询。

### 3.2 服务端与出口端双向内部通信协议

控制面与数据面之间的内部 HTTP 接口统一通过 **HTTPS + 节点级 HMAC-SHA256 签名** 鉴权。

**通用请求头**：
- `X-Spear-Node-Id`：出口节点唯一标识（如 `exit-sg-01`）。
- `X-Spear-Timestamp`：当前 Unix 秒级时间戳；接收方拒绝与本地时钟偏差超过 ±30 秒的请求，防止重放攻击。
- `X-Spear-Signature`：使用节点共享密钥 `node_secret` 计算的十六进制 HMAC-SHA256 摘要，签名原文为：
  ```text
  <HTTP_METHOD>\n<REQUEST_PATH>\n<TIMESTAMP>\n<SHA256_HEX(REQUEST_BODY)>
  ```

#### 接口 1：凭证在线核验（出口端 → 服务端）
- **路径**：`POST /internal/v1/tokens/verify`
- **请求体**：
  ```json
  {
    "token_id": "0194b8c0-7f2a-7c3d-8a1e-9b2c3d4e5f6a"
  }
  ```
- **响应约定**：
  - `200 OK`：`{"valid": true, "status": "active", "expires_at": 1798761600}`
  - `403 Forbidden`：`{"valid": false, "reason": "revoked"}` 或 `{"valid": false, "reason": "expired"}`
  - `404 Not Found`：`{"valid": false, "reason": "not_found"}`

#### 接口 2：凭证吊销推送（服务端 → 出口端）
- **路径**：`POST /internal/v1/revoke`
- **请求体**：
  ```json
  {
    "token_id": "0194b8c0-7f2a-7c3d-8a1e-9b2c3d4e5f6a"
  }
  ```
- **响应约定**：`200 OK`（`{"ok": true}`）。出口端收到后立即将该 `token_id` 写入本地吊销缓存、释放对应租约，并在启用连接追踪时主动关闭其底层 TCP 连接。

## 4. 控制面设计：服务端（`spear-server`）

### 4.1 内部模块划分

| 模块 | 职责说明 |
| :--- | :--- |
| **Auth 模块** | 对接 AEGIS（Casdoor）OIDC Authorization Code Flow（含 `state` 与 PKCE），管理 HttpOnly Session Cookie 与角色鉴权 |
| **Token 模块** | 负责凭证配额事务校验、Ed25519 签发、元数据持久化、吊销状态变更与在线核验接口 |
| **Node Sync 模块** | 维护已注册出口节点清单，在凭证被吊销时并发异步向各在线出口节点推送 `/internal/v1/revoke` |
| **Config Generator 模块** | 基于当前凭证生成 `frpc.toml` 模板，并提供短时效一次性配置拉取码（`One-Time Code`）用于跨平台安装脚本 |
| **Admin 模块** | 面向管理员提供用户配额调整、全局凭证检索与强制吊销、出口节点管理能力 |

### 4.2 凭证配额与生命周期

每个凭证处于以下三种状态之一：`active`（有效）、`expired`（自然过期，按 `expires_at <= now()` 动态判定）或 `revoked`（主动吊销）。

- **配额校验**：用户创建新凭证时，服务端在数据库事务内执行统计：
  ```sql
  SELECT COUNT(*) FROM tokens
  WHERE user_id = ? AND status = 'active' AND expires_at > ?;
  ```
  当有效凭证数量达到 `users.max_tokens`（默认 `10`，管理员可按人调整）时拒绝创建。
- **不落盘明文凭证**：数据库仅记录凭证 ID 与元信息，完整签名 Token 仅在创建成功时一次性展示给用户；若用户遗失，需吊销旧凭证并重新签发。

### 4.3 数据库 Schema（SQLite / PostgreSQL 通用）

**1. `users`（用户表）**

| 字段 | 类型 | 约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | TEXT | PK | AEGIS OIDC `sub` 唯一标识 |
| `username` | TEXT | NOT NULL | 展示用户名 |
| `email` | TEXT | | 邮箱地址（用于审计与联系） |
| `role` | TEXT | NOT NULL DEFAULT `'member'` | 角色：`member` 或 `admin` |
| `max_tokens` | INTEGER | NOT NULL DEFAULT `10` | 允许同时持有的有效凭证上限 |
| `created_at` | INTEGER | NOT NULL | 创建时间（Unix 秒） |

**2. `tokens`（凭证元数据表）**

| 字段 | 类型 | 约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | TEXT | PK | 凭证 ID（`tid`，UUIDv7） |
| `user_id` | TEXT | FK → `users.id`, INDEX | 所属用户 ID |
| `name` | TEXT | NOT NULL | 用户自定义备注（如“实验室开发机”） |
| `status` | TEXT | NOT NULL DEFAULT `'active'` | `active` 或 `revoked` |
| `expires_at` | INTEGER | NOT NULL, INDEX | 过期时间（Unix 秒） |
| `created_at` | INTEGER | NOT NULL | 创建时间（Unix 秒） |
| `revoked_at` | INTEGER | NULL | 吊销时间（Unix 秒） |
| `last_seen_at` | INTEGER | NULL | 最近一次通过出口核验的时间 |

**3. `exit_nodes`（出口节点表）**

| 字段 | 类型 | 约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | TEXT | PK | 节点 ID（如 `exit-sg-01`） |
| `name` | TEXT | NOT NULL | 节点展示名称 |
| `internal_url` | TEXT | | 接收吊销推送的出口管理端点地址 |
| `secret_enc` | TEXT | NOT NULL | 加密存储的节点 HMAC 通信密钥 |
| `enabled` | BOOLEAN | NOT NULL DEFAULT `1` | 节点启用状态 |

### 4.4 面向 Web 控制台的 REST API

| 方法与路径 | 鉴权要求 | 功能说明 |
| :--- | :--- | :--- |
| `GET /auth/login` | 公开 | 生成 `state`/PKCE 并重定向至 AEGIS OIDC 授权页 |
| `GET /auth/callback` | 公开 | 校验回调并换取用户信息，同步本地 `users` 记录并签发 Session Cookie |
| `POST /auth/logout` | Session | 销毁当前登录会话 |
| `GET /api/v1/tokens` | Session | 查询当前用户的凭证列表、状态与剩余配额 |
| `POST /api/v1/tokens` | Session | 创建新凭证（指定 `name` 与有效期），返回一次性明文 Token 及配置模板 |
| `DELETE /api/v1/tokens/{id}` | Session | 吊销指定凭证并触发出口端异步吊销推送 |
| `POST /api/v1/tokens/{id}/bootstrap-code` | Session | 为刚创建的配置签发 60 秒一次性消费码，供一键脚本安全拉取配置 |
| `PATCH /api/v1/admin/users/{id}/quota` | Admin Session | 管理员调整指定用户的 `max_tokens` 配额 |
| `GET /api/v1/admin/tokens` | Admin Session | 管理员分页检索全量凭证并支持强制吊销 |

## 5. 数据面设计：出口端（`spear-exit` + Caddy）

出口节点由两层组成：**边缘代理层（Caddy）** 与 **隧道应用层（`spear-exit`）**。

### 5.1 边缘代理层（Caddy）
- 监听公网 `80`（自动 301 重定向至 HTTPS）与 `443` 端口。
- 通过 Cloudflare DNS-01 Challenge 自动签发并续期 `*.spear.asynclab.top` 通配符 TLS 证书。
- 将解密后的 HTTP 流量透传 `Host` 与 `X-Real-IP` 请求头，反向代理至本机回环地址 `127.0.0.1:8080`（`spear-exit` 的 `vhostHTTPPort`）。

### 5.2 隧道应用层（`spear-exit` 单二进制内部结构）

`spear-exit` 在单一 Go 进程中整合以下四个子模块：

#### 1. 内嵌隧道引擎（`frp/server.Service`）
- 启动时根据 `spear-exit.yaml` 构造 `v1.ServerConfig`，启用 `transport.tls.force = true` 强制加密控制与数据连接，设置 `subDomainHost = "spear.asynclab.top"` 与 `vhostHTTPPort = 8080`。
- 通过 `cfg.HTTPPlugins` 将 `Login`、`NewProxy`、`Ping`、`CloseProxy` 四个事件指向本进程监听的本地环回端口（如 `127.0.0.1:19000`）。

#### 2. 进程内插件处理器（Policy & Auth Handler）

| 事件钩子 | 校验与执行流程 | 拒绝策略 |
| :--- | :--- | :--- |
| **`Login`** | 1. 提取 `content.user` 与 `content.metas["token"]`。<br>2. 执行 Ed25519 验签，校验 `payload.tid == content.user` 且 `payload.exp > now()`。<br>3. 检查本地吊销缓存；若命中直接拒绝。<br>4. 若开启单连接限制，检查内存租约表：若该 `tid` 存在未过期租约且 `run_id` 不同，拒绝新连接。<br>5. 调用服务端 `POST /internal/v1/tokens/verify` 确认凭证有效。<br>6. 写入内存租约 `{tid, run_id, exp, max_p, last_verify_at, lease_until: now+90s}`。 | 返回 `{"reject": true, "reject_reason": "..."}`，立即终止握手 |
| **`NewProxy`** | 1. 依据 `run_id` 检索活跃租约并确认 `exp > now()`。<br>2. **协议白名单**：仅允许 `proxy_type == "http"`，拦截 `tcp`/`udp`/`https` 等非受控代理类型。<br>3. **域名合规性**：要求 `custom_domains` 为空；`subdomain` 必须满足正则 `^[a-z0-9]([a-z0-9-]{1,30}[a-z0-9])?$` 且不在系统保留字黑名单中。<br>4. **数量配额**：校验该 `run_id` 当前已开启 Proxy 数量未达到 `max_p`。<br>5. 校验通过后交由 `frp/server` 原生路由表执行子域名唯一性检查（冲突时自动拒绝）。 | 返回 `{"reject": true, "reject_reason": "..."}` |
| **`Ping`** | 1. 依据 `run_id` 查找租约；不存在则拒绝（清理出口端重启后的残留连接）。<br>2. 校验 `exp > now()` 且未命中本地吊销缓存。<br>3. 若距 `last_verify_at` 超过 `verify_cache_ttl`（默认 60 秒），回源调用 `/internal/v1/tokens/verify` 复核；服务端短暂不可达时在 `fail_open_on_ping_grace` 宽限期内放行。<br>4. 全部通过则续期 `lease_until = now + 90s`。 | 返回 `{"reject": true}`，删除租约并等待连接断开 |
| **`CloseProxy`** | 扣减该 `run_id` 的活跃 Proxy 计数，并输出结构化审计日志。 | 无（通知事件） |

#### 3. 内存状态管理器（`StateManager`）
- **租约表（`LeaseStore`）**：并发安全的内存 Map，维护 `tid -> Lease` 与 `run_id -> tid` 双向索引，后台协程每 30 秒扫描清理超过 `lease_until` 的过期项。出口节点重启后租约自动归零，重连客户端通过 `Login` 自动重建状态。
- **吊销缓存（`RevocationCache`）**：内存 TTL 集合，记录已吊销的 `tid`（保留至原凭证 `exp` 到期后自动淘汰），确保已吊销凭证在本地被即时拦截。

#### 4. 内部控制服务与连接终止器
- 监听内部管理地址，接收来自 `spear-server` 的 HMAC 签名 `POST /internal/v1/revoke` 推送并更新 `RevocationCache`。
- **连接终止机制**：
  - **标准模式（默认）**：凭证失效或被吊销后，由 `Ping` 钩子拒绝下一次心跳，`frp/server` 在 `heartbeatTimeout`（60–90 秒）内自动关闭控制连接并回收所有子域名路由。
  - **实时强踢模式（可选）**：由 `spear-exit` 自主监听 `:7000`，通过自定义 `TrackingListener` 包裹每个 `net.Conn` 并经由 `svr.HandleListener(trackingListener, false)` 注入 `frp/server`；在 `Login` 阶段绑定 `tid -> remoteAddr -> net.Conn`，收到吊销推送时直接调用 `conn.Close()` 实现毫秒级断连。

## 6. 客户端设计（原生 `frpc`）

- **二进制来源**：成员直接下载官方 `frpc`（支持 Windows / macOS / Linux）。
- **配置约定**：
  - `user` 必须与凭证中的 `tid` 一致，`frp/server` 会自动以 `{user}.{proxy_name}` 隔离代理命名空间，避免不同成员的代理名相互冲突。
  - 凭证通过 `metadatas.token` 传递，并开启 `transport.tls.enable = true` 确保公网传输加密。
  - 心跳间隔设为 `30` 秒、超时设为 `90` 秒，与出口端租约 TTL 保持一致。
- **安全下发方式**：
  - 方式一：在 Web 控制台前端实时生成 `frpc.toml`，用户直接复制或下载至本地。
  - 方式二：Web 控制台签发 60 秒一次性 `One-Time Code`，提供一键安装脚本命令（如 PowerShell / Bash），脚本凭一次性码向服务端 `POST` 换取完整 `frpc.toml` 后立即作废该码，避免明文凭证出现在 URL 或访问日志中。

## 7. 标准配置文件参考

### 7.1 出口端 `spear-exit.yaml`

```yaml
node_id: "exit-sg-01"
node_secret: "${SPEAR_NODE_SECRET}"
ed25519_public_keys:
  v1: "${SPEAR_ED25519_PUBKEY_BASE64}"

server:
  verify_url: "https://spear.asynclab.top/internal/v1/tokens/verify"
  verify_cache_ttl: "60s"
  fail_open_on_ping_grace: "180s"

frp:
  bind_addr: "0.0.0.0"
  bind_port: 7000
  vhost_http_port: 8080
  subdomain_host: "spear.asynclab.top"
  tls_force: true
  heartbeat_timeout: 90
  max_pool_count: 5

policy:
  single_conn_per_token: true
  lease_ttl: "90s"
  default_max_proxies: 3
  allowed_proxy_types: ["http"]
  reserved_subdomains: ["www", "api", "admin", "aegis", "spear", "mail", "ns1", "ns2"]

internal_admin:
  listen_addr: "127.0.0.1:19001"
  enable_instant_kick: false
```

### 7.2 出口端 `Caddyfile`

```caddyfile
*.spear.asynclab.top {
    tls {
        dns cloudflare {env.CF_API_TOKEN}
    }
    reverse_proxy 127.0.0.1:8080 {
        header_up Host {http.request.host}
        header_up X-Real-IP {http.request.remote.host}
    }
}
```

### 7.3 客户端 `frpc.toml` 模板

```toml
serverAddr = "exit.spear.asynclab.top"
serverPort = 7000

# 与凭证内 tid 保持一致，用于自动隔离不同客户端的代理名称
user = "0194b8c0-7f2a-7c3d-8a1e-9b2c3d4e5f6a"

# 启用 TLS 加密与心跳配置
transport.tls.enable = true
transport.heartbeatInterval = 30
transport.heartbeatTimeout = 90

# 通过 metadatas 携带 SPEAR 签名凭证
metadatas.token = "spear_eyJ2IjoxLCJ0aWQiOiIwMTk0YjhjMC03ZjJhLTdjM2QtOGExZS05YjJjM2Q0ZTVmNmEiLCJleHAiOjE3OTg3NjE2MDB9.BASE64URL_ED25519_SIG"

[[proxies]]
name = "local-dev"
type = "http"
localIP = "127.0.0.1"
localPort = 3000
# 最终公网访问地址：https://my-app.spear.asynclab.top
subdomain = "my-app"
```

## 8. 安全模型、审计与扩展规划

### 8.1 安全威胁与防护矩阵

| 威胁场景 | 攻击方式 | 防护机制 |
| :--- | :--- | :--- |
| **凭证伪造与数据库冲击** | 批量发送随机或篡改凭证试图打满服务端查询 | 出口端离线执行 Ed25519 验签与 `exp` 校验，非法请求直接丢弃 |
| **已吊销/过期凭证继续存活** | 凭证失效后客户端维持既有 TCP 长连接不断开 | 服务端推送吊销 + `Ping` 周期复核，拒绝心跳或直接关闭底层连接 |
| **凭证多端共享滥用** | 同一凭证被复制至多台设备并发建连 | 出口端内存租约表执行 `tid -> run_id` 单连接互斥控制 |
| **客户端越权抢占端口或域名** | 修改本地配置改用 `tcp` 端口或配置任意 `customDomains` | `NewProxy` 强制协议白名单（仅 `http`）、禁止 `customDomains` 与保留子域名 |
| **内部控制接口重放或伪造** | 截获并重放服务端与出口端间的核验或吊销请求 | HTTPS + `POST` Body + 节点级 HMAC-SHA256 签名（±30 秒时间窗口） |
| **公网异常流量溯源** | 成员误暴露无鉴权内部服务导致安全事件 | 出口端输出结构化审计日志，按 `tid` 关联至服务端 AEGIS 用户账号 |

### 8.2 审计日志与故障降级
- **结构化审计**：`spear-exit` 以 JSON 格式记录 `Login`、`NewProxy`、`CloseProxy` 及所有 `Reject` 事件，必含字段：`timestamp`、`event`、`tid`、`run_id`、`subdomain`、`client_ip`、`result`、`reason`。
- **降级策略**：服务端短暂不可用时，`Login` 阶段坚持 **Fail-Closed**（拒绝新建连接，保证安全边界），`Ping` 阶段在 `fail_open_on_ping_grace`（默认 3 分钟）宽限期内放行已在线隧道，避免服务端发版重启导致全实验室连接集体中断。

### 8.3 多出口节点与打包演进
- **单仓库双子命令**：`spear-server` 与 `spear-exit` 可按需合并为单一 `spear` 可执行文件（通过 `spear server` / `spear exit` 子命令启动），进一步简化 CI/CD 与镜像构建。
- **多节点扩展**：新增出口节点只需在服务端 `exit_nodes` 表登记并分发独立 `node_id`/`node_secret` 与共享 Ed25519 公钥；服务端吊销凭证时自动广播至所有启用节点。
