# SPEAR

**Secure Penetration & Encrypted Access Relay** · 安全穿透与加密接入中继

AsyncLab 的 HTTP 内网穿透服务。`spear-server` 管理 AEGIS 登录、凭证、成员配额和出口节点，`spear-exit` 内嵌 frp v0.73.0，在出口校验凭证并转发请求。成员使用官方 frpc。控制台、使用文档、标识和字体均嵌入服务端二进制。

[使用文档](http://localhost:8080/docs) · [技术架构](docs/spear_architecture_spec.md) · [实施与验收](docs/implementation_plan.md)

## 本机运行

本工作区的 `.local` 目录已配置本机开发密钥和 AEGIS 回调。下面的命令从仓库根目录执行，适用于 Windows PowerShell。先停止正在运行的对应程序，再覆盖二进制。

```powershell
go build -o .local/ ./spear-server ./spear-exit
```

在两个终端分别启动控制面和出口端。

```powershell
.\.local\spear-server.exe -config .local/spear-server.yaml
```

```powershell
.\.local\spear-exit.exe -config .local/spear-exit.yaml
```

打开 [http://localhost:8080](http://localhost:8080)，选择 AEGIS 登录。以 `my-app` 为例，创建凭证后把下载的 `frpc.toml` 放到 frpc 所在目录。启动本地 HTTP 应用和 frpc，再通过 Host 头访问本机出口。

```powershell
curl.exe --noproxy "*" -H "Host: my-app.spear.asynclab.top" http://127.0.0.1:18080/
```

### 从全新检出初始化

使用 Go 1.26。复制两个 YAML 模板到 `.local`，按下表设置开发值。路径相对于启动程序的工作目录。配置中的 `${VARIABLE}` 从进程环境读取。Git 忽略 `.local`，每套环境使用独立密钥。

| 文件 | 字段 | 本机开发值 |
| --- | --- | --- |
| `spear-server/spear-server.yaml` | `listen_addr`、`base_url` | `127.0.0.1:8080`、`http://localhost:8080` |
| | `database`、`client.server_addr` | `.local/spear.db`、`127.0.0.1` |
| | `initial_node.internal_url` | `http://127.0.0.1:19001` |
| `spear-exit/spear-exit.yaml` | `server.verify_url` | `http://127.0.0.1:8080/internal/v1/tokens/verify` |
| | `frp.bind_addr`、`frp.vhost_http_port` | `127.0.0.1`、`18080` |
| | `internal_admin.enable_instant_kick` | `true` |

在控制面可信环境执行一次密钥生成命令，分别保存输出的四个值。

```sh
go run ./spear-server -keygen
```

| 环境变量 | 使用方 | 用途 |
| --- | --- | --- |
| `SPEAR_OIDC_CLIENT_SECRET` | 控制面 | 由 AEGIS 的 AsyncLab / Spear 应用提供 |
| `SPEAR_ED25519_SEED` | 控制面 | 32 字节 Ed25519 私钥种子，标准 Base64 |
| `SPEAR_STORAGE_KEY` | 控制面 | AES-256-GCM 加密数据库中的节点密钥，随数据库单独备份 |
| `SPEAR_ED25519_PUBKEY_BASE64` | 出口端 | 对应签名公钥，标准 Base64 |
| `SPEAR_NODE_SECRET` | 对应出口端及控制面初始化 | 节点独享 HMAC 密钥 |

首次初始化 SQLite 时，控制面把 `initial_node` 登记到数据库。后续通过「出口节点」维护资料、启停和轮换密钥。初始化后可以从控制面 YAML 移除 `initial_node` 段。分发新签名公钥时，先把新旧公钥按 `kid` 同时放入各出口的 `ed25519_public_keys`，再切换控制面的 `key_id` 及种子。旧凭证全部过期后可移除旧公钥。

### 身份和权限

控制面从 `https://aegis.asynclab.top` 发现 OIDC 端点，使用授权码、PKCE S256、state 和 nonce。回调由 `base_url` 加 `/callback` 生成。开发使用 `http://localhost:8080/callback`，生产使用 `https://spear.asynclab.top/callback`。另提供 `/auth/callback` 兼容入口。

新用户默认为成员。登录后点击右上角头像复制用户 ID，把需要管理权限的 OIDC `sub` 写入控制面配置的 `admin_subjects` 数组，重启并重新登录生效。本地测试名单由本机配置维护，仓库中的生产模板使用空名单。

会话保存在控制面内存，有效期 12 小时。创建凭证时返回一次明文，SQLite 只记录元数据。当前会话可在创建后 5 分钟内生成一次性下发码，每个码有效 60 秒，兑换、吊销或退出后清除临时配置。控制面重启会结束会话和未完成的下发。

## 生产部署

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/ ./spear-server ./spear-exit
```

1. 使用仓库中两份生产 YAML 模板，按上表分发密钥。控制面运行 `./spear-server -config spear-server.yaml`，出口运行 `./spear-exit -config spear-exit.yaml`。
2. 将 `spear.asynclab.top` 解析至控制面，将 `*.spear.asynclab.top` 与 `exit.spear.asynclab.top` 解析至出口。frpc 使用 `exit.spear.asynclab.top:7000` 直连，给该记录使用 DNS only。
3. 控制面使用 [控制面 Caddyfile](spear-server/Caddyfile) 转发至 `127.0.0.1:9090`。出口使用包含 `dns.providers.cloudflare` 的 Caddy 和 [出口 Caddyfile](spear-exit/Caddyfile)。为出口 Caddy 设置具有对应域名 DNS 权限的 `CF_API_TOKEN`，由 DNS-01 申请通配符证书。两端分别运行 `caddy run --config Caddyfile`。
4. 向公网开放 Caddy 的 TCP 80、443 和出口的 TCP 7000。出口 HTTP 转发端口 8080、管理端口 19001 和随机插件端口监听回环地址。Caddy 将 `POST https://exit.spear.asynclab.top/internal/v1/revoke` 送往管理端口。控制面和出口之间使用按节点签名的 HTTPS 请求，时钟偏差上限为 30 秒。
5. 登录生产控制台，新建凭证，按 `/docs` 接入一个测试应用并访问域名。吊销后检查出口 JSON 审计事件及路由回收。

默认每个节点独立维护单连接租约与子域名占用。凭证签发默认允许 3 个 HTTP 代理，域名策略由出口执行。心跳间隔 30 秒，租约 90 秒，在线核验缓存 60 秒。控制面短暂不可达时，出口拒绝新登录，已连接的隧道在缓存到期后有 180 秒复核宽限。标准模式通过下一次心跳和超时回收路由，启用 `enable_instant_kick` 后会直接关闭 TCP 连接。

## 验证

```sh
go test ./...
go test -race ./...
go vet ./...
```

竞态检查使用支持 cgo 的本机工具链。Go 测试使用临时数据库和本地 HTTP 服务。应用使用 DM Sans 和 Noto Sans SC 可变字体，授权见 [DM Sans](spear-server/web/LICENSE) 与 [Noto Sans SC](spear-server/web/files/OFL-NotoSansSC.txt)。中文字体按界面用字裁剪，其他字形由设备字体补足。
