# SPEAR 部署指南

本文说明如何在 Linux 生产环境部署 SPEAR。示例使用以下域名，请替换为你的实际值：

- 控制面：`spear.example.com`
- 出口管理域名：`exit.spear.example.com`
- 成员应用通配域名：`*.spear.example.com`
- OIDC 提供方：`https://aegis.example.com`

仓库中的 YAML 和 Caddyfile 模板包含 `spear.asynclab.top`、`aegis.asynclab.top` 等现有部署值。部署前必须统一替换为实际域名、OIDC 客户端和节点参数。

## 部署拓扑

推荐将控制面和出口部署在不同主机上。每个组件只暴露必要端口：

| 主机 | 组件 | 监听地址 | 暴露范围 |
| --- | --- | --- | --- |
| 控制面 | Caddy | `0.0.0.0:80`、`0.0.0.0:443` | 公网 |
| 控制面 | `spear-server` | `127.0.0.1:9090` | 仅本机 |
| 出口 | Caddy | `0.0.0.0:80`、`0.0.0.0:443` | 公网 |
| 出口 | `spear-exit`（frp 监听） | `0.0.0.0:7000` | 公网 |
| 出口 | `spear-exit`（HTTP 入口） | `127.0.0.1:8080` | 仅本机 |
| 出口 | `spear-exit`（内部管理） | `127.0.0.1:19001` | 仅本机 |

数据流如下：

1. 成员通过控制面完成 OIDC 登录并创建凭证。
2. 成员设备上的官方 `frpc` 通过 TLS 连接出口的 TCP 7000 端口。
3. Caddy 在出口终止通配符 HTTPS，并将流量转发至 `127.0.0.1:8080`。
4. `spear-exit` 验签、核验状态并执行域名与配额策略，再由内嵌 frp 转发到成员应用。
5. 吊销时，控制面向 `https://exit.spear.example.com/internal/v1/revoke` 发送带节点 HMAC 签名的请求。

若控制面与出口必须部署在同一主机，请将两个站点的 Caddy 配置合并到同一个 Caddy 实例，避免同时占用 80 与 443 端口。

## 前置条件

部署前准备：

- 两台 Linux 主机，推荐 `amd64` 或 `arm64`
- 两个域名解析记录对应的公网 IPv4 或 IPv6 地址
- 一个支持授权码流程和 PKCE S256 的 OIDC 提供方
- OIDC 应用的回调地址：`https://spear.example.com/callback`
- Caddy 2，并包含 DNS 提供方插件
- 控制面与出口主机均启用 NTP，系统时钟偏差不超过 30 秒
- 发布包，或 Go 1.26 用于从源码构建

`spear-server` 使用内嵌 SQLite，不需要单独部署 PostgreSQL、MySQL 或 Redis。

如果使用 Cloudflare DNS，需要创建具有目标区域 **Zone / DNS / Edit** 权限的 API Token。Caddy 必须包含 `github.com/caddy-dns/cloudflare`；如果使用其他 DNS 提供商，请替换 Caddyfile 中的 `dns` 指令并安装对应插件。

## 1. 准备运行账户与目录

在控制面和出口主机分别执行：

```sh
sudo groupadd --system spear
sudo useradd --system --gid spear --home-dir /var/lib/spear --create-home --shell /usr/sbin/nologin spear
sudo install -d -o root -g spear -m 0750 /opt/spear/bin
sudo install -d -o root -g spear -m 0750 /etc/spear
sudo install -d -o spear -g spear -m 0750 /var/lib/spear
```

目录用途：

- `/opt/spear/bin`：`spear-server` 与 `spear-exit` 可执行文件
- `/etc/spear`：YAML 配置和环境变量文件
- `/var/lib/spear`：控制面 SQLite 数据库及工作目录

配置与环境变量文件不应存放在 Git 仓库、静态 Web 目录或成员可读目录中。

## 2. 获取可执行文件

### 使用发布包

从 [GitHub Releases](https://github.com/Muimi272/SPEAR/releases) 下载与主机系统和架构对应的压缩包，同时下载 `SHA256SUMS`：

```sh
sha256sum --check SHA256SUMS --ignore-missing
mkdir -p server-package exit-package
tar -xzf spear-server_linux_amd64.tar.gz -C server-package
tar -xzf spear-exit_linux_amd64.tar.gz -C exit-package
```

每个压缩包包含目标二进制、对应 YAML 模板和 `Caddyfile`。

### 从源码构建

在仓库根目录执行：

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -o bin/ ./spear-server ./spear-exit
```

按目标机器架构调整 `GOARCH`。SQLite 驱动为纯 Go 实现，构建时不需要 CGO。

安装二进制：

```sh
sudo install -o root -g spear -m 0750 bin/spear-server /opt/spear/bin/spear-server
sudo install -o root -g spear -m 0750 bin/spear-exit /opt/spear/bin/spear-exit
```

使用发布包时，将源路径分别替换为 `server-package/spear-server` 与 `exit-package/spear-exit`。

## 3. 生成密钥与保存环境变量

在受信任的控制面主机执行一次：

```sh
sudo -u spear /opt/spear/bin/spear-server -keygen
```

该命令只输出随机值，不会读写配置或数据库。保存以下输出：

- `SPEAR_ED25519_SEED`
- `SPEAR_ED25519_PUBKEY_BASE64`
- `SPEAR_STORAGE_KEY`
- `SPEAR_NODE_SECRET`

再向 OIDC 提供方获取 `SPEAR_OIDC_CLIENT_SECRET`。不要复用其他应用的密钥。

创建控制面环境变量文件：

```ini
SPEAR_OIDC_CLIENT_SECRET=...
SPEAR_ED25519_SEED=...
SPEAR_STORAGE_KEY=...
SPEAR_NODE_SECRET=...
```

创建出口环境变量文件：

```ini
SPEAR_NODE_SECRET=...
SPEAR_ED25519_PUBKEY_BASE64=...
```

设置权限：

```sh
sudo install -o root -g spear -m 0640 /dev/null /etc/spear/server.env
sudo install -o root -g spear -m 0640 /dev/null /etc/spear/exit.env
```

再将上面的变量内容分别写入 `/etc/spear/server.env` 和 `/etc/spear/exit.env`。生产环境应限制 `spear` 组和部署管理员访问这些文件。

重要限制：

- `SPEAR_STORAGE_KEY` 用于解密 SQLite 中的出口节点密钥。丢失或更换该值会导致已有数据库无法解密，当前版本不提供在线密钥迁移。
- `SPEAR_ED25519_SEED` 丢失后无法继续签发与现有公钥兼容的新凭证，只能执行签名密钥轮换。
- 环境变量文件、数据库和备份不得存放在同一可公开访问的位置。

## 4. 配置 DNS

为控制面与出口创建 DNS 记录：

| 名称 | 类型 | 指向 | 代理状态 |
| --- | --- | --- | --- |
| `spear.example.com` | A / AAAA | 控制面公网地址 | DNS only |
| `exit.spear.example.com` | A / AAAA | 出口公网地址 | DNS only |
| `*.spear.example.com` | A / AAAA | 出口公网地址 | DNS only |

`exit.spear.example.com` 必须为 DNS only，因为 `frpc` 会直接连接 TCP 7000。通配符记录在本方案中同样使用 DNS only，由 Caddy 通过 DNS-01 签发证书并直接提供 HTTPS。

同时确认 OIDC 应用中登记的授权回调地址为：

```text
https://spear.example.com/callback
```

控制面同时兼容 `/auth/callback`，但 `base_url + "/callback"` 是默认回调路径。

## 5. 配置控制面

将仓库的 [`spear-server.yaml`](../spear-server/spear-server.yaml) 复制为 `/etc/spear/spear-server.yaml`，替换为实际值。生产配置示例：

```yaml
listen_addr: "127.0.0.1:9090"
base_url: "https://spear.example.com"
database: "/var/lib/spear/spear.db"
admin_subjects: []
oidc:
  issuer: "https://aegis.example.com"
  client_id: "your-oidc-client-id"
  client_secret: "${SPEAR_OIDC_CLIENT_SECRET}"
key_id: v1
ed25519_seed: "${SPEAR_ED25519_SEED}"
storage_key: "${SPEAR_STORAGE_KEY}"
client:
  server_addr: "exit.spear.example.com"
  server_port: 7000
  subdomain_host: "spear.example.com"
  max_proxies: 3
initial_node:
  id: "exit-sg-01"
  name: "Singapore"
  internal_url: "https://exit.spear.example.com"
  secret: "${SPEAR_NODE_SECRET}"
  enabled: true
```

字段说明：

- `listen_addr`：控制面内部监听地址，公网流量由 Caddy 转发。
- `base_url`：用户访问控制台的公网 HTTPS 地址，同时用于生成 OIDC 回调。
- `database`：SQLite 文件绝对路径。运行用户必须对父目录具有写权限。
- `admin_subjects`：允许管理控制台的 OIDC `sub` 列表。初始部署保持为空，完成首次登录后再添加管理员。
- `oidc.issuer`：OIDC Issuer；程序会从该地址发现端点。
- `key_id` 与 `ed25519_seed`：当前凭证签名密钥。
- `client.server_addr`、`client.server_port`：写入成员 `frpc.toml` 的出口连接地址。
- `client.subdomain_host`：成员代理的子域名根域。
- `initial_node.internal_url`：吊销推送的出口 HTTPS 基址，程序会自动追加 `/internal/v1/revoke`。
- `initial_node` 只在新数据库初始化时写入；数据库已存在后修改该段不会更新节点。

配置解析拒绝未知字段，无效配置会阻止程序启动。完成 systemd 配置后应通过 `systemctl` 启动并检查日志。

### 设置管理员

首次启动时 `admin_subjects` 为空，所有新用户都是成员。使用目标账号登录一次，点击控制台右上角头像复制用户 ID，把该 OIDC `sub` 加入 `admin_subjects`：

```yaml
admin_subjects:
  - "your-oidc-sub"
```

重启 `spear-server` 并重新登录。角色变更只在下次登录同步时写入数据库。

## 6. 配置出口

将仓库的 [`spear-exit.yaml`](../spear-exit/spear-exit.yaml) 复制为 `/etc/spear/spear-exit.yaml`。生产配置示例：

```yaml
node_id: "exit-sg-01"
node_secret: "${SPEAR_NODE_SECRET}"
ed25519_public_keys:
  v1: "${SPEAR_ED25519_PUBKEY_BASE64}"
server:
  verify_url: "https://spear.example.com/internal/v1/tokens/verify"
  verify_cache_ttl: 60s
  fail_open_on_ping_grace: 180s
frp:
  bind_addr: "0.0.0.0"
  bind_port: 7000
  vhost_http_port: 8080
  subdomain_host: "spear.example.com"
  tls_force: true
  heartbeat_timeout: 90
  max_pool_count: 5
policy:
  single_conn_per_token: true
  lease_ttl: 90s
  default_max_proxies: 3
  allowed_proxy_types: ["http"]
  reserved_subdomains: ["www", "api", "admin", "aegis", "spear", "mail", "ns1", "ns2", "exit"]
internal_admin:
  listen_addr: "127.0.0.1:19001"
  enable_instant_kick: false
```

字段说明：

- `node_id` 与 `node_secret` 必须与控制面登记的节点一致。
- `ed25519_public_keys` 可同时包含多个 `kid`，用于平滑轮换签名公钥。
- `verify_url` 必须使用 HTTPS，并精确指向 `/internal/v1/tokens/verify`。
- `frp.bind_port` 是 `frpc` 直接连接的端口；`frp.vhost_http_port` 只绑定回环地址，由 Caddy 反向代理。
- `frp.tls_force` 必须为 `true`。只有同时提供 `tls_cert_file` 和 `tls_key_file` 时才使用自有服务器证书。
- `policy.allowed_proxy_types` 当前只接受 `["http"]`。
- `internal_admin.listen_addr` 必须是回环 IP；管理请求应由出口 Caddy 通过 HTTPS 转发。
- `enable_instant_kick: true` 会在吊销时主动关闭对应 TCP 连接；关闭时使用心跳和租约超时回收。

配置解析拒绝未知字段，无效配置会阻止程序启动。完成 systemd 配置后应通过 `systemctl` 启动并检查日志。

## 7. 配置 Caddy

### 控制面

使用或参考 [`spear-server/Caddyfile`](../spear-server/Caddyfile)，将域名替换为实际控制面域名：

```caddyfile
spear.example.com {
    reverse_proxy 127.0.0.1:9090
}
```

### 出口

使用或参考 [`spear-exit/Caddyfile`](../spear-exit/Caddyfile)：

```caddyfile
http://*.spear.example.com {
    redir https://{host}{uri} 301
}

*.spear.example.com {
    tls {
        dns cloudflare {env.CF_API_TOKEN}
    }

    @admin {
        host exit.spear.example.com
        path /internal/v1/revoke
        method POST
    }
    handle @admin {
        reverse_proxy 127.0.0.1:19001
    }

    handle {
        reverse_proxy 127.0.0.1:8080 {
            header_up Host {http.request.host}
            header_up X-Real-IP {http.request.remote.host}
        }
    }
}
```

出口 Caddy 必须能加载 `dns.providers.cloudflare`。如果当前 Caddy 发行版未内置该模块，可使用 `xcaddy` 构建：

```sh
xcaddy build --with github.com/caddy-dns/cloudflare
```

将 DNS API Token 写入 `/etc/spear/caddy.env`：

```ini
CF_API_TOKEN=...
```

设置权限，并通过 systemd 覆盖文件把该变量传给 Caddy：

```sh
sudo install -o root -g caddy -m 0640 /dev/null /etc/spear/caddy.env
sudo systemctl edit caddy
```

在编辑器中加入：

```ini
[Service]
EnvironmentFile=/etc/spear/caddy.env
```

将控制面或出口的实际内容写入 `/etc/caddy/Caddyfile`，然后校验：

```sh
sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
```

如果出口 Caddy 以其他用户或自有 systemd 单元运行，请按实际服务用户调整环境变量文件和权限。

## 8. 配置 systemd

### `spear-server`

创建 `/etc/systemd/system/spear-server.service`：

```ini
[Unit]
Description=SPEAR control plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=spear
Group=spear
WorkingDirectory=/var/lib/spear
EnvironmentFile=/etc/spear/server.env
ExecStart=/opt/spear/bin/spear-server -config /etc/spear/spear-server.yaml
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
ReadWritePaths=/var/lib/spear

[Install]
WantedBy=multi-user.target
```

### `spear-exit`

创建 `/etc/systemd/system/spear-exit.service`：

```ini
[Unit]
Description=SPEAR exit node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=spear
Group=spear
WorkingDirectory=/var/lib/spear
EnvironmentFile=/etc/spear/exit.env
ExecStart=/opt/spear/bin/spear-exit -config /etc/spear/spear-exit.yaml
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX

[Install]
WantedBy=multi-user.target
```

应用单元文件：

```sh
sudo systemctl daemon-reload
sudo systemctl enable spear-server
sudo systemctl enable spear-exit
```

在控制面只启用 `spear-server`，在出口只启用 `spear-exit`。

## 9. 防火墙与网络

仅开放以下入站端口：

| 主机 | 端口 | 协议 | 来源 |
| --- | --- | --- | --- |
| 控制面 | 80、443 | TCP | 公网 |
| 出口 | 80、443、7000 | TCP | 公网 |

不要向公网开放：

- 控制面的 `9090`
- 出口的 `8080` 与 `19001`
- 出口端内部随机插件端口

出口需要访问控制面的 HTTPS 接口，控制面也需要访问出口的 HTTPS 吊销接口。若使用防火墙或安全组，允许两台主机之间以及它们访问 OIDC 提供方的出站 TCP 443。

## 10. 启动与验收

推荐先启动控制面，再启动出口和出口 Caddy：

```sh
sudo systemctl start spear-server
sudo systemctl start spear-exit
sudo systemctl reload-or-restart caddy
```

在控制面启动 `spear-server` 与该主机的 Caddy，在出口启动 `spear-exit` 与该主机的 Caddy。

检查服务：

```sh
sudo systemctl status spear-server
sudo systemctl status spear-exit
sudo systemctl status caddy
```

检查监听地址：

```sh
sudo ss -lntp
```

预期状态：

- 控制面 `spear-server` 仅监听 `127.0.0.1:9090`
- 出口 `spear-exit` 监听 `0.0.0.0:7000`，并仅在本机监听 `8080` 与 `19001`
- Caddy 监听 `80` 与 `443`

检查控制面 HTTPS：

```sh
curl -fsS -o /dev/null -w '%{http_code}\n' https://spear.example.com/
```

预期返回 `200`。然后检查出口 7000 端口 TLS 握手：

```sh
openssl s_client -connect exit.spear.example.com:7000 -servername exit.spear.example.com </dev/null
```

接下来完成端到端验收：

1. 登录控制台，按“设置管理员”完成管理员配置。
2. 创建一个测试凭证，设置子域名 `my-app` 和本地端口。
3. 在成员设备启动监听本机端口的 HTTP 服务，并用官方 `frpc v0.73.0` 加载下载的 `frpc.toml`。
4. 访问 `https://my-app.spear.example.com`。
5. 在出口执行 `sudo journalctl -u spear-exit -f`，确认出现 `Login`、`NewProxy` 审计事件。
6. 吊销该凭证，确认后续请求被拒绝，并在配置即时断连时连接被主动关闭。

首次成功初始化数据库后，可以从控制面 YAML 移除 `initial_node` 段，并从 `server.env` 移除不再需要的 `SPEAR_NODE_SECRET`。后续节点信息、启停和密钥更新通过控制台“出口节点”页面维护。

## 11. 日常运维

### 备份

需要备份：

- SQLite 数据库 `/var/lib/spear/spear.db`
- 控制面 `/etc/spear/server.env`
- 出口 `/etc/spear/exit.env`
- Caddy 的 DNS API Token
- 两份 Caddyfile 与 systemd 单元

`SPEAR_STORAGE_KEY` 必须与数据库配套保存，否则数据库中的节点密钥无法解密。建议把密钥备份与数据库备份分开加密保存，并定期演练恢复。

使用 `sqlite3` 在线备份：

```sh
sudo install -d -m 0700 /var/backups/spear
sudo sqlite3 /var/lib/spear/spear.db ".backup '/var/backups/spear/spear-$(date +%F).db'"
```

没有 `sqlite3` 命令时，可短暂停止 `spear-server` 后复制数据库文件，再启动服务。停止控制面会结束内存会话和未完成的一次性配置下发。

### 签名密钥轮换

1. 生成新的 Ed25519 密钥对，只取新的 `SPEAR_ED25519_SEED` 与公钥，不复用其他密钥。
2. 为所有出口的 `ed25519_public_keys` 增加新 `kid`，保留旧公钥，重启各出口。
3. 更新控制面的 `key_id` 与 `ed25519_seed`，重启控制面。
4. 等待旧凭证自然过期，或提前吊销需要停用的旧凭证。
5. 确认没有使用旧公钥的有效凭证后，从出口配置移除旧公钥。

### 节点密钥轮换

节点密钥同时用于控制面核验和吊销请求签名。更换期间两端短暂不一致会导致请求返回 `401`，因此应在维护窗口执行：

1. 停止对应出口。
2. 更新出口环境变量中的 `SPEAR_NODE_SECRET`。
3. 在控制台“出口节点”页面更新该节点密钥，或更新数据库中的加密密钥。
4. 启动出口并验证新登录与吊销推送。

多出口节点必须分别使用独立的 `node_id` 与 `node_secret`，不得共享节点密钥。

### 升级

1. 备份数据库、配置和密钥。
2. 停止 `spear-server` 与 `spear-exit`。
3. 替换二进制，保留配置与数据库。
4. 启动服务并执行端到端验收。

SQLite 当前 `user_version` 为 `1`。程序会拒绝打开更高版本的数据库；不要使用旧二进制直接启动新版数据库。版本升级时先阅读 Release Notes。

### 日志与审计

`spear-exit` 将 JSON 审计事件输出到标准输出，由 systemd journal 收集：

```sh
sudo journalctl -u spear-exit -f
```

审计事件包含时间、事件类型、凭证 ID、run ID、子域名、客户端 IP、结果和原因。生产环境应为 journal 配置保留周期和访问权限，并避免把日志发送到不受信任的第三方。

## 12. 常见故障

| 现象 | 可能原因 | 处理方式 |
| --- | --- | --- |
| 启动提示 `missing environment variable` | 环境变量未写入或 systemd 未加载 | 检查 `EnvironmentFile` 与变量名 |
| 启动提示 `check base_url and OIDC settings` | 域名、路径、客户端 ID 或密钥无效 | 检查 HTTPS 地址、OIDC 配置与回调 |
| 启动提示 `cannot decrypt node secret` | `SPEAR_STORAGE_KEY` 与数据库不匹配 | 恢复原密钥或原数据库；不要直接更换密钥 |
| 登录回调提示状态无效 | 回调地址不一致或登录超过 10 分钟 | 核对 OIDC 回调与 `base_url` |
| 内部核验或吊销返回 `401` | 时钟偏差超过 30 秒、节点 ID 或密钥不一致 | 启用 NTP，核对两端节点配置 |
| 通配符证书签发失败 | Caddy 缺少 DNS 插件、Token 权限不足 | 检查 `CF_API_TOKEN`、DNS 权限与 Caddy 模块 |
| 浏览器返回 `404` | 隧道未上线、子域名错误或租约过期 | 检查 `frpc` 日志、`NewProxy` 审计和心跳 |
| 浏览器返回 `502` | 本地应用未监听或拒绝 Host | 在本机直接访问应用，核对 `localIP`、`localPort` |
| 提示凭证已占用 | 同一凭证已建立连接 | 关闭旧 `frpc`，或为新设备创建独立凭证 |
| 修改 `initial_node` 不生效 | 节点仅在首次初始化时写入 | 在控制台“出口节点”页面修改 |

查看服务日志：

```sh
sudo journalctl -u spear-server -n 200 --no-pager
sudo journalctl -u spear-exit -n 200 --no-pager
```

## 安全清单

- 所有公网访问只经过 HTTPS；frp 强制 TLS。
- 只暴露 80、443、7000 等必要端口，8080、9090、19001 仅监听回环地址。
- 为控制面和出口使用独立的系统账户、密钥和主机权限。
- `server.env`、`exit.env`、`caddy.env` 权限不超过 `0640`，数据库目录权限不超过 `0750`。
- OIDC 应用仅允许受信任用户登录，管理员通过 `admin_subjects` 最小化授权。
- 定期轮换 OIDC 客户端密钥、节点密钥和签名密钥，并保留可回滚窗口。
- 在目标应用自行实施身份验证、授权、访问日志和漏洞防护。
- 不在仓库、Issue、日志或聊天中粘贴 `frpc.toml`、环境变量或生产密钥。
- 定期更新 Go 依赖、Caddy 与 frp，升级前先在测试环境完成回归。
