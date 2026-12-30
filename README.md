# SPEAR

[![Build and release](https://github.com/Muimi272/SPEAR/actions/workflows/release.yml/badge.svg)](https://github.com/Muimi272/SPEAR/actions/workflows/release.yml)

**Secure Penetration & Encrypted Access Relay** · 安全穿透与加密接入中继

SPEAR 是一套面向团队内部开发与测试环境的 HTTP 内网穿透服务。它基于 frp v0.73.0 构建，将控制面与数据面分离：`spear-server` 负责 OIDC 登录、凭证、成员配额和出口节点管理，`spear-exit` 在公网出口校验凭证并转发流量，成员直接使用官方 `frpc`。

[快速开始](#快速开始) · [生产部署指南](docs/deployment.md) · [系统架构](docs/spear_architecture_spec.md) · [GitHub Releases](https://github.com/Muimi272/SPEAR/releases)

## 特性

- **OIDC 统一登录**：使用授权码流程、PKCE S256、`state` 和 `nonce`，兼容 AEGIS、Casdoor 等 OIDC 提供方。
- **控制面与数据面分离**：身份、配额和凭证生命周期由 `spear-server` 管理；出口节点只持有公钥与节点通信密钥。
- **原生 frpc 接入**：成员无需安装定制客户端，直接使用官方 `frpc` 和控制台生成的 `frpc.toml`。
- **双层凭证校验**：出口先执行 Ed25519 离线验签，再通过带节点 HMAC 签名的内部 HTTPS 接口复核状态。
- **受控数据面**：仅允许 HTTP 代理，支持单凭证单连接、代理数量配额、子域名唯一性和保留域名策略。
- **即时吊销与降级控制**：支持吊销推送、心跳续租和可选即时断连；控制面短暂不可用时按策略处理在线与新建连接。
- **单二进制交付**：控制台、使用文档、标识和字体均嵌入 `spear-server`，数据库使用内嵌 SQLite，无需独立数据库服务。

## 组件

| 组件 | 部署位置 | 职责 |
| --- | --- | --- |
| `spear-server` | 控制面 | Web 控制台、OIDC 登录、SQLite、凭证签发与吊销、节点管理、在线核验 |
| `spear-exit` | 公网出口 | 内嵌 frp 服务端、凭证与域名策略、内存租约、审计、吊销接收 |
| Caddy | 控制面与出口 | 自动 HTTPS、通配符证书、反向代理 |
| 官方 `frpc` | 成员设备 | 连接出口并暴露本地 HTTP 服务 |

## 环境要求

- Go **1.26** 或更新版本（从源码构建）
- 兼容 OpenID Connect 的身份提供方
- 官方 `frpc` **v0.73.0**
- 生产环境：Linux、Caddy 2、可解析的公网域名及支持 DNS-01 的 DNS 提供商

普通构建不依赖 CGO，SQLite 驱动已内嵌。运行 `go test -race` 时仍需本机具备支持 CGO 的 C 工具链。

## 快速开始

以下步骤用于本机开发。生产环境请使用[部署指南](docs/deployment.md)。

开发命令适用于 Bash、Zsh 或 WSL；Windows PowerShell 请使用等价的目录创建、复制和环境变量设置命令。

### 1. 准备配置

```sh
mkdir -p .local
cp spear-server/spear-server.yaml .local/spear-server.yaml
cp spear-exit/spear-exit.yaml .local/spear-exit.yaml
```

将配置调整为本机开发值，并把 OIDC 参数替换为你的开发应用：

| 文件 | 字段 | 本机开发值 |
| --- | --- | --- |
| `.local/spear-server.yaml` | `listen_addr`、`base_url` | `127.0.0.1:8080`、`http://localhost:8080` |
|  | `database`、`client.server_addr` | `.local/spear.db`、`127.0.0.1` |
|  | `initial_node.internal_url` | `http://127.0.0.1:19001` |
| `.local/spear-exit.yaml` | `server.verify_url` | `http://127.0.0.1:8080/internal/v1/tokens/verify` |
|  | `frp.bind_addr`、`frp.vhost_http_port` | `127.0.0.1`、`18080` |
|  | `internal_admin.enable_instant_kick` | `true` |

在 OIDC 身份提供方中登记回调地址 `http://localhost:8080/callback`。

### 2. 生成密钥

```sh
go run ./spear-server -keygen
```

命令会输出以下四个值。保存输出，并另外准备 OIDC 客户端密钥。

| 环境变量 | 使用方 | 用途 |
| --- | --- | --- |
| `SPEAR_OIDC_CLIENT_SECRET` | `spear-server` | OIDC 客户端密钥 |
| `SPEAR_ED25519_SEED` | `spear-server` | 32 字节 Ed25519 私钥种子，标准 Base64 |
| `SPEAR_STORAGE_KEY` | `spear-server` | 加密数据库内节点密钥的 AES-256-GCM 密钥，标准 Base64 |
| `SPEAR_ED25519_PUBKEY_BASE64` | `spear-exit` | 与签名私钥对应的 Ed25519 公钥，标准 Base64 |
| `SPEAR_NODE_SECRET` | `spear-exit`、`spear-server` 首次初始化 | 出口节点专用 HMAC 密钥 |

`.local/`、`.env*`、数据库文件和本地 YAML 已被 Git 忽略，不要将真实密钥提交到仓库。

### 3. 启动服务

在第一个终端设置 `spear-server` 所需环境变量并启动控制面：

```sh
export SPEAR_OIDC_CLIENT_SECRET='...'
export SPEAR_ED25519_SEED='...'
export SPEAR_STORAGE_KEY='...'
export SPEAR_NODE_SECRET='...'
go run ./spear-server -config .local/spear-server.yaml
```

在第二个终端设置出口所需环境变量并启动数据面：

```sh
export SPEAR_NODE_SECRET='...'
export SPEAR_ED25519_PUBKEY_BASE64='...'
go run ./spear-exit -config .local/spear-exit.yaml
```

首次启动控制面时会初始化 SQLite，并把 `initial_node` 登记为第一个出口节点。新用户默认为成员；将需要管理权限的 OIDC `sub` 写入 `admin_subjects`，重启控制面并重新登录后生效。

打开 [http://localhost:8080](http://localhost:8080) 登录，创建凭证并下载 `frpc.toml`。启动一个监听本机的 HTTP 服务，再用官方 `frpc v0.73.0` 加载该配置。若本机开发环境不经过 Caddy，可通过 Host 头访问出口：

```sh
curl --noproxy '*' -H "Host: my-app.spear.asynclab.top" http://127.0.0.1:18080/
```

## 使用方式

1. 通过已配置的 OIDC 身份提供方登录控制台。
2. 创建凭证，填写名称、子域名、本地端口和有效期。
3. 保存仅在创建时展示一次的 `frpc.toml`，使用官方 `frpc` 启动隧道。
4. 通过 `https://<子域名>.<subdomain_host>` 访问本地 HTTP 服务。

默认限制如下：

- 每份凭证最多同时运行 3 个 HTTP 代理，可在签发配置中调整。
- 在每个出口节点上，每份凭证默认只允许建立一个客户端连接；多设备使用请分别创建凭证。
- 子域名长度为 1 位，或 3 至 32 位的小写字母、数字和中间连字符。
- `www`、`api`、`admin`、`aegis`、`spear`、`mail`、`ns1`、`ns2`、`exit` 为保留子域名。
- 控制台在部署后提供 `/docs` 使用文档和一次性配置下发命令。

SPEAR 不提供目标应用自身的身份验证。公开地址可被任何知道域名的人访问，请在应用层配置认证和访问控制。

## 配置参考

仓库提供两份配置模板：

- [`spear-server/spear-server.yaml`](spear-server/spear-server.yaml)
- [`spear-exit/spear-exit.yaml`](spear-exit/spear-exit.yaml)

敏感字段使用 `${VARIABLE}` 语法从进程环境读取；变量缺失时程序会拒绝启动。配置解析启用未知字段检查，拼写错误的键会导致启动失败。配置字段、密钥轮换、服务单元和故障排查见[部署指南](docs/deployment.md)。

## 构建与测试

```sh
go build -o bin/ ./spear-server ./spear-exit
go test ./...
go test -race ./...
go vet ./...
```

Go 测试使用临时 SQLite 数据库和本地 HTTP 服务，不依赖外部数据库。

## 发布

推送到 `main`、面向 `main` 的 Pull Request 或手动运行 GitHub Actions 时，工作流会测试并构建 `spear-server` 与 `spear-exit`。产物覆盖：

- Linux 与 Windows
- `amd64` 与 `arm64`
- 每个程序对应的 YAML 配置模板和 `Caddyfile`
- `SHA256SUMS` 校验文件

推送 `v1.2.3` 形式的标签会创建正式 GitHub Release；推送 `v1.2.3-rc.1` 形式的标签会创建预发行版。

本机可使用 Go 与 Python 3.11 或更新版本生成同一组发布包：

```sh
python3 scripts/package-release.py bin/release
cd bin/release
sha256sum --check SHA256SUMS
```

Windows 下将 `python3` 替换为 `python`。

## 安全模型

- OIDC 登录使用授权码、PKCE S256、`state` 和 `nonce`；会话仅保存在内存中，默认有效期为 12 小时。
- 数据库只保存凭证元数据，不保存完整明文凭证；明文仅在创建时返回一次。
- 出口端先执行 Ed25519 离线验签，再通过节点 HMAC 签名请求复核；内部请求时间偏差上限为 30 秒。
- 数据面仅接受 HTTP 代理，并限制代理数量、连接数、子域名格式和保留名称。
- frp 控制与数据连接启用强制 TLS，公网 HTTPS 由 Caddy 终止；控制面与出口之间必须使用 HTTPS。
- 吊销事件会推送至启用中的出口节点；标准模式通过下一次心跳和超时回收路由，也可启用即时断连。

部署安全清单和密钥管理建议见[部署指南](docs/deployment.md#安全清单)。

## 文档

- [生产部署指南](docs/deployment.md)
- [系统架构说明](docs/spear_architecture_spec.md)
- 控制台内置使用文档：部署完成后访问 `/docs`

## 许可证

本项目基于 [MIT License](LICENSE) 开源。

## 第三方许可

界面使用 DM Sans 与 Noto Sans SC 字体，分别遵循 [DM Sans 字体许可](spear-server/web/LICENSE) 和 [Noto Sans SC 字体许可](spear-server/web/files/OFL-NotoSansSC.txt)（SIL Open Font License 1.1）。
