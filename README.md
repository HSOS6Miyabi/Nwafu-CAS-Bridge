# Nwafu CAS Bridge

使用 Rust 编写的轻量级 CAS 认证转接服务。通过 OAuth 2.0 授权码流程，将 CAS 用户身份接入 Casdoor 或其他支持自定义 OAuth 2.0 提供商的服务。采用异步 I/O、分片内存存储和按需唤醒的过期清理机制，并根据容器资源限制自动调整并发参数。

Docker Hub 镜像：[kenvix/cas-bridge](https://hub.docker.com/r/kenvix/cas-bridge)，支持 Linux amd64。运行镜像包含静态链接的可执行文件及 CA 证书，以非 root 用户运行。所有部署地址、客户端凭据和运行参数均通过外部配置提供。

## 一、接入架构

```mermaid
sequenceDiagram
    participant U as 用户浏览器
    participant C as Casdoor
    participant B as Nwafu CAS Bridge
    participant S as CAS 认证服务器
    U->>C: 选择 CAS 登录
    C-->>U: 重定向至 OAuth 授权端点
    U->>B: GET /authorize
    B-->>U: 设置会话 Cookie 并重定向至 CAS
    U->>S: 完成 CAS 登录
    S-->>U: 重定向至 CAS 服务回调地址（携带 ticket）
    U->>B: GET /cas-callback
    B->>S: 校验 ticket 和 service
    S-->>B: 返回 CAS XML 用户信息
    B-->>U: 重定向至 Casdoor（携带 code 和 state）
    U->>C: 返回 Casdoor 回调地址
    C->>B: POST /token，兑换访问令牌
    B-->>C: 返回 Bearer 访问令牌
    C->>B: GET /userinfo
    B-->>C: 返回用户信息 JSON
    C-->>U: 完成登录
```

转接服务充当 CAS 客户端和 OAuth 2.0 授权码提供商。业务应用通过 Casdoor 登录时，可继续使用 Casdoor 提供的标准 OAuth 2.0 或 OpenID Connect（OIDC）接口。

本服务支持具有客户端密钥的服务端授权码客户端以及 S256 PKCE。访问令牌为短期不透明字符串，须通过用户信息接口获取身份信息。当前不提供 OIDC Discovery、ID Token、JWKS、刷新令牌、令牌撤销、单点登出或动态客户端注册接口。

### 1. 地址规划

本文使用以下虚构域名说明配置。实际部署时将它们替换为相应服务的 HTTPS 地址。

| 服务 | 示例地址 | 作用 |
| --- | --- | --- |
| CAS 认证服务器 | `https://cas.example.invalid` | 提供 CAS 登录及 Ticket 验证服务 |
| 转接服务 | `https://bridge.example.invalid` | 对外提供 OAuth 2.0 接口并接收 CAS 回调 |
| Casdoor | `https://idp.example.invalid` | 接收 OAuth 授权码并为业务应用提供身份认证 |
| 下游业务应用 | `https://app.example.invalid` | 使用 Casdoor 登录的应用 |

需要分别配置三种回调地址：

| 配置位置 | 示例地址 | 用途 |
| --- | --- | --- |
| CAS 服务注册及 `CAS_BRIDGE_SERVICE_URL` | `https://bridge.example.invalid/cas/bridge/callback` | CAS 登录成功后，浏览器将 Ticket 送回转接服务 |
| `CAS_BRIDGE_CALLBACKS` | `https://idp.example.invalid/callback` | 转接服务向 Casdoor 交付授权码 |
| Casdoor 应用的 Redirect URLs | `https://app.example.invalid/callback` | Casdoor 完成认证后，浏览器返回业务应用 |

CAS 登录和 Ticket 验证必须使用完全一致的 `service` 参数。OAuth 授权请求与令牌兑换请求中的 `redirect_uri` 也必须一致，并且属于 `CAS_BRIDGE_CALLBACKS`。地址中的协议、域名、端口、路径、尾部斜杠及查询字符串均应保持一致。所有配置的 CAS 地址和 OAuth 回调地址必须为绝对 HTTPS URL，不允许携带 URL 用户凭据、片段或冲突的协议参数。

## 二、部署转接服务

### 1. 准备客户端凭据

为 Casdoor 自定义 OAuth 提供商分配一个独立的客户端 ID，例如 `example-client`，并生成高强度随机客户端密钥。在部署主机上执行：

```sh
openssl rand -hex 32
```

安全保存生成的原始密钥，供 Casdoor 的 Client secret 使用。然后计算密钥的 SHA-256 摘要，例如在 Bash 中执行：

```bash
read -rs -p 'OAuth 客户端密钥: ' CLIENT_SECRET
printf '\n'
printf '%s' "$CLIENT_SECRET" | sha256sum
unset CLIENT_SECRET
```

将输出中的 64 位十六进制摘要填入 `CAS_BRIDGE_EXPECTED_CLIENT_SECRET_SHA256`。计算摘要时不要附加换行符。原始密钥仅保存在受保护的 OAuth 客户端中；摘要及部署配置也应妥善保管。摘要为空时，健康检查仍可使用，但服务拒绝新的授权请求及令牌兑换。

### 2. 配置 Docker Compose

仓库中的 [compose.yaml](compose.yaml) 提供通用部署配置，默认使用 `kenvix/cas-bridge:latest`。在同一目录新建 `compose.local.yaml`，填写实际配置：

```yaml
services:
  cas-bridge:
    environment:
      CAS_BRIDGE_SERVICE_URL: "https://bridge.example.invalid/cas/bridge/callback"
      CAS_BRIDGE_LOGIN_URL: "https://cas.example.invalid/login"
      CAS_BRIDGE_VALIDATE_URL: "https://cas.example.invalid/p3/serviceValidate"
      CAS_BRIDGE_CALLBACKS: '["https://idp.example.invalid/callback"]'
      CAS_BRIDGE_EXPECTED_CLIENT_ID: "example-client"
      CAS_BRIDGE_EXPECTED_CLIENT_SECRET_SHA256: ""
      CAS_BRIDGE_FLOW_COOKIE: "cas_bridge_flow"
      CAS_BRIDGE_COOKIE_PATH: "/cas/bridge/"
      CAS_BRIDGE_REQUIRE_PKCE: "true"
      CAS_BRIDGE_BIND_SERVICE_TO_FLOW: "false"
```

将虚构地址、客户端 ID 和空摘要替换为实际值。验证地址应使用 CAS 服务器实际提供的、返回 CAS XML 的 `serviceValidate` 或 `p3/serviceValidate` 接口。若有多个允许的 OAuth 回调地址，可在 JSON 数组中逐个列出。当前实例仅使用一组客户端 ID 和密钥。

`compose.local.yaml` 已列入 `.gitignore`；不要将部署配置提交到公开仓库。也可以直接通过环境变量设置这些参数。

启动服务：

```sh
chmod 600 compose.local.yaml
docker compose -f compose.yaml -f compose.local.yaml config --quiet
docker compose -f compose.yaml -f compose.local.yaml pull
docker compose -f compose.yaml -f compose.local.yaml up -d
docker compose -f compose.yaml -f compose.local.yaml ps
curl -fsS http://127.0.0.1:18084/health
```

完成密钥配置并正常启动后，健康检查返回：

```json
{"status":"up","mode":"CAS bridge","configured":true}
```

`configured` 表示已配置格式有效的客户端密钥摘要。该接口不主动访问 CAS 服务器，也不验证客户端密钥是否与 Casdoor 中的实际值一致。

默认仅在宿主机回环地址公开端口 `18084`。可通过 `CAS_BRIDGE_PUBLISH_ADDRESS`、`CAS_BRIDGE_HOST_PORT` 和 `CAS_BRIDGE_CONTAINER_PORT` 修改网络配置，通过 `CAS_BRIDGE_HEALTH_INTERVAL` 修改容器健康检查间隔。生产环境宜使用明确的版本标签，以便控制升级时间。

### 3. 配置 HTTPS 反向代理

以下 Nginx 示例假定反向代理运行在 Docker 宿主机上，已经配置 HTTPS 证书，转接服务监听 `127.0.0.1:18084`。将这些 location 块加入转接服务域名对应的 HTTPS server 块：

```nginx
location = /cas/bridge/authorize {
    access_log off;
    proxy_pass http://127.0.0.1:18084/authorize;
}

location = /cas/bridge/callback {
    access_log off;
    proxy_pass http://127.0.0.1:18084/cas-callback;
}

location = /cas/bridge/token {
    access_log off;
    proxy_pass http://127.0.0.1:18084/token;
    proxy_set_header Authorization $http_authorization;
}

location = /cas/bridge/userinfo {
    access_log off;
    proxy_pass http://127.0.0.1:18084/userinfo;
    proxy_set_header Authorization $http_authorization;
}

location = /cas/bridge/health {
    proxy_pass http://127.0.0.1:18084/health;
}
```

如反向代理也在容器中运行，应根据实际网络配置使用可达的服务名称和端口。反向代理应保留请求方法、查询字符串、请求体、Cookie、Authorization 头及响应中的 Location 和 Set-Cookie 头；不得缓存认证接口的响应。关闭含授权码和 Ticket 的访问日志，并避免其他日志组件记录这些凭据。

上述路径配置对应的 CAS 服务地址为 `https://bridge.example.invalid/cas/bridge/callback`，OAuth 授权地址为 `https://bridge.example.invalid/cas/bridge/authorize`。浏览器访问这两个端点时应使用相同的 HTTPS 域名，且 Cookie 路径应覆盖两者。浏览器会话 Cookie 使用 `Secure`、`HttpOnly` 和 `SameSite=Lax` 属性。CAS 回调地址必须由 CAS 服务管理方允许使用，并通过浏览器 GET 请求传递 Ticket。

如 CAS 服务允许在已注册的回调地址上附加查询参数，建议将 `CAS_BRIDGE_BIND_SERVICE_TO_FLOW` 设为 `true`。每次登录时，转接服务生成独立的随机 `bridge_flow` 参数，将其加入 CAS 的 `service` 地址，并在回调及 Ticket 验证时检查同一会话。启用前须确认 CAS 服务登记规则允许该参数，且 CAS 会按完整的 `service` 地址验证 Ticket。仅接受固定回调地址的 CAS 服务可保持此参数为 `false`。固定地址模式仍依赖浏览器会话 Cookie，无法将 CAS Ticket 与特定登录会话进行独立的服务地址绑定。启用会话地址绑定后，每次登录使用独立的 Cookie 名称和随机值，可在同一浏览器中并行完成多个登录流程。完成某次登录时仅删除该流程的 Cookie。固定地址模式使用单个会话 Cookie。新会话成功替换旧会话时会重新生成凭据并复用其存储位置；若可用字节预算不足，则保留原有会话。

重新加载反向代理后，检查公网健康端点：

```sh
curl -fsS https://bridge.example.invalid/cas/bridge/health
```

## 三、Casdoor 接入指南

### 1. 创建自定义 OAuth 提供商

在 Casdoor 管理控制台中打开「身份 → 提供商」，添加一个提供商。分类选择 `OAuth`，类型选择尚未使用的 `Custom`（或 `Custom2` 至 `Custom10`）。

按照以下内容配置，字段名以当前 Casdoor 版本的界面为准：

| Casdoor 配置项 | 示例值或填写方法 |
| --- | --- |
| Name | `nwafu-cas` |
| Display name | `校园统一身份认证` |
| Category | `OAuth` |
| Type | `Custom` |
| Client ID | 与 `CAS_BRIDGE_EXPECTED_CLIENT_ID` 一致 |
| Client secret | 第一步生成的原始客户端密钥 |
| Auth URL | `https://bridge.example.invalid/cas/bridge/authorize` |
| Token URL | `https://bridge.example.invalid/cas/bridge/token` |
| UserInfo URL | `https://bridge.example.invalid/cas/bridge/userinfo` |
| Scope | `profile email`（转接服务返回固定用户信息字段，不根据 Scope 筛选字段） |
| Enable PKCE | 启用（S256）；与转接服务的 `CAS_BRIDGE_REQUIRE_PKCE` 配合使用 |
| Logout URL | 留空 |
| Favicon | 按需要填写 |

使用自定义 OAuth 类型。转接服务没有 OIDC 发现或 ID Token 接口。若 Casdoor 版本尚未提供 PKCE 选项，可暂时将 `CAS_BRIDGE_REQUIRE_PKCE` 设置为 `false`；即使不强制要求 PKCE，凡是授权请求携带 S256 challenge，兑换令牌时仍必须验证对应的 verifier。客户端密钥认证采用 HTTP Basic（OAuth 表单编码后的凭据）或表单中的 `client_id` 和 `client_secret`。Casdoor 的服务端必须能够访问 Token URL 和 UserInfo URL，浏览器必须能够访问 Auth URL 和 CAS 服务回调地址。

Casdoor 向外部 OAuth 提供商发送的回调地址通常为其公开站点的 `/callback`。如果部署在子路径或使用其他回调地址，以实际授权请求中的 `redirect_uri` 为准，并将其加入转接服务的回调白名单。

官方参考：[添加自定义 OAuth 提供商](https://casdoor.ai/zh/docs/provider/oauth/CustomProvider/)。

### 2. 配置用户字段映射

在提供商编辑页面的 User mapping（用户映射）中填写以下对应关系。左列为 Casdoor 用户字段，右列为转接服务 JSON 中的字段名：

| Casdoor 字段 | JSON 字段名 |
| --- | --- |
| ID | `id` |
| Username | `username` |
| Display name | `displayName` |
| Email | `email` |
| Affiliation | `affiliation` |

其中 ID 和 Username 均来自 CAS 返回的用户标识。ID 是建立稳定的外部身份关联所必需的字段。其他未返回的用户字段留空；邮箱验证状态保持为未验证。

Casdoor 的自定义 OAuth 提供商默认读取 `email_verified` 作为邮箱验证状态，亦可通过提供商 API 将 `userMapping.emailVerified` 显式指定为 `email_verified`。本服务始终返回布尔值 `false`，因此邮箱保持未验证状态。

官方参考：[用户字段映射](https://casdoor.ai/docs/provider/oauth/user-mapping/)。

### 3. 将提供商添加到 Casdoor 应用

1. 打开 Casdoor 管理控制台中负责业务登录的应用。
2. 在 Providers（提供商）配置中添加刚创建的 OAuth 提供商。
3. 启用该提供商的 Can sign in（允许登录）。如需在首次登录时自动创建用户，根据组织注册策略启用 Can sign up（允许注册）。
4. 配置 Binding rule（账号绑定规则）。建议由管理员先确认现有账号与 CAS 用户标识的对应关系；若无法确认，禁用自动绑定。只有用户名命名规则及归属均可信时，才启用按用户名匹配。由于邮箱未经本服务验证，不应以邮箱自动绑定现有账号。
5. 保存应用，在其登录页面确认出现对应的认证按钮。

首次登录是否创建账号、是否需要补全资料以及账号权限均由 Casdoor 应用和组织的策略决定。转接服务不直接创建 Casdoor 用户，也不分配组织角色。

### 4. 验证完整登录流程

使用无痕浏览窗口打开 Casdoor 应用登录页，点击新增的认证按钮，在 CAS 页面完成正常登录。核对：

- 浏览器的授权请求包含 `client_id`、`redirect_uri`、`response_type=code` 和非空 `state`。
- CAS 登录后，浏览器返回配置的 CAS 服务回调地址，转接服务成功验证 Ticket。
- 浏览器回到 Casdoor 的回调地址，并携带一次性授权码及原样返回的 `state`。
- Casdoor 服务端成功兑换令牌、读取用户信息，并完成登录；用户 ID、用户名及显示名称符合预期。
- 退出应用后重新登录，使用同一 CAS 用户应关联到原有 Casdoor 用户。

检查浏览器网络请求时，不要复制或分享真实 Ticket、授权码、访问令牌、Cookie 或客户端密钥。授权码有效期默认 60 秒且只能消费一次。

### 5. 下游业务应用接入 Casdoor

已接入 CAS 身份提供商的 Casdoor 应用可以继续作为标准 OIDC 提供商对接业务系统。业务应用应创建或使用 Casdoor 中的对应应用，配置业务系统自身的回调地址，并使用 Casdoor 应用的客户端凭据。

| 业务应用 OIDC 配置项 | 示例 |
| --- | --- |
| Issuer | `https://idp.example.invalid`（使用实际 Discovery 文档中的 issuer） |
| Discovery URL | `https://idp.example.invalid/.well-known/openid-configuration` |
| Client ID / Client secret | Casdoor 应用分配的凭据 |
| Redirect URI | `https://app.example.invalid/callback` |
| Scope | `openid profile email`，按业务需要选择 |

在 Casdoor 应用的 Redirect URLs 中登记业务系统的回调地址。业务系统应通过 Discovery 文档获取授权端点、令牌端点和 JWKS，并按 OIDC 客户端库的要求验证签名、issuer、audience、有效期、state 和 nonce。

业务系统使用 Casdoor 签发的令牌和客户端凭据；转接服务提供商所用的客户端凭据只用于 Casdoor 与转接服务之间的 OAuth 请求。如需直接对接转接服务，应采用下文的自定义 OAuth 2.0 接口。

官方参考：[连接标准 OIDC 客户端](https://casdoor.ai/zh/docs/how-to-connect/oidc-client/)。

## 四、OAuth 2.0 接口参考

下表同时列出服务的内部路径及前述反向代理配置对应的外部路径。直接调用时应使用对外 HTTPS 地址。

| 方法 | 内部路径 | 外部路径 | 用途 |
| --- | --- | --- | --- |
| GET | `/health` | `/cas/bridge/health` | 检查服务状态 |
| GET | `/authorize` | `/cas/bridge/authorize` | 开始授权码流程 |
| GET | `/cas-callback` | `/cas/bridge/callback` | 接收 CAS Ticket |
| POST | `/token` | `/cas/bridge/token` | 兑换访问令牌 |
| GET | `/userinfo` | `/cas/bridge/userinfo` | 查询用户信息 |

### 1. 授权请求

OAuth 客户端应生成不可预测的 `state`，将其与本次浏览器登录会话关联保存，然后将浏览器重定向到授权地址：

```text
https://bridge.example.invalid/cas/bridge/authorize?response_type=code&client_id=example-client&redirect_uri=https%3A%2F%2Fidp.example.invalid%2Fcallback&state=RANDOM_STATE&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
```

示例中的 `RANDOM_STATE` 仅为占位符。示例 challenge 来自 [RFC 7636 附录 B](https://www.rfc-editor.org/rfc/rfc7636#appendix-B) 的公开测试数据。实际客户端应为每次登录独立生成随机 state 及符合规范的 code_verifier，以 `BASE64URL(SHA256(code_verifier))`（不带填充字符）生成 code_challenge，并安全保存 verifier。客户端 ID、回调地址及响应类型必须符合配置。支持默认的查询字符串响应形式；显式指定 `response_mode` 时只能使用 `query`。转接服务设置浏览器会话 Cookie 后返回 HTTP 302，将浏览器送往 CAS 登录地址。

### 2. CAS 验证及授权码返回

CAS 登录成功后，将浏览器重定向到服务回调地址：

```text
https://bridge.example.invalid/cas/bridge/callback?ticket=ST-EXAMPLE
```

开启会话地址绑定时，CAS 回调还须保留授权时生成的 `bridge_flow` 查询参数。转接服务向 CAS 验证接口发送 `ticket` 和对应的 `service`，检查返回的 CAS XML 响应。验证成功后，通过 HTTP 302 向 OAuth 客户端的回调地址传递授权码：

```text
https://idp.example.invalid/callback?code=EXAMPLE_CODE&state=RANDOM_STATE
```

OAuth 客户端必须验证收到的 `state` 与本次登录保存的值一致，再在服务端兑换授权码。

### 3. 兑换令牌

令牌接口要求 `Content-Type: application/x-www-form-urlencoded`。客户端 ID 和密钥支持 HTTP Basic 或表单认证。以下是使用 HTTP Basic 的命令示例（curl 将提示输入原始客户端密钥）：

```sh
curl --fail-with-body -sS \
  --user 'example-client' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode 'code=EXAMPLE_CODE' \
  --data-urlencode 'code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk' \
  --data-urlencode 'redirect_uri=https://idp.example.invalid/callback' \
  https://bridge.example.invalid/cas/bridge/token
```

示例采用普通字母、数字和连字符组成的客户端 ID 及十六进制密钥。若客户端凭据包含特殊字符，应遵循 OAuth 2.0 的 HTTP Basic 表单编码规则，或使用 URL 编码的表单认证。真实授权码及 verifier 来自当前登录流程，且须在授权码有效期内兑换。只有成功生成访问令牌后，授权码才会被消费；重复兑换已消费的授权码将失败。未使用 PKCE 的授权请求在兑换时须省略 code_verifier。

成功响应示例：

```json
{
  "access_token": "EXAMPLE_ACCESS_TOKEN",
  "token_type": "Bearer",
  "expires_in": 600
}
```

访问令牌默认有效 600 秒，无刷新令牌。过期后应重新执行登录流程。

### 4. 获取用户信息

```sh
curl --fail-with-body -sS \
  -H 'Authorization: Bearer EXAMPLE_ACCESS_TOKEN' \
  https://bridge.example.invalid/cas/bridge/userinfo
```

示例响应：

```json
{
  "id": "2026000001",
  "username": "2026000001",
  "displayName": "示例用户",
  "email": "user@example.invalid",
  "affiliation": "",
  "email_verified": false
}
```

CAS 用户属性映射规则：

| JSON 字段 | CAS XML 来源 |
| --- | --- |
| `id`、`username` | `cas:authenticationSuccess/cas:user` |
| `displayName` | 优先取 `userName`、`nickName`、`cn`，均为空时取用户标识 |
| `email` | `cas:attributes` 中的 `email`，缺失时为空字符串 |
| `affiliation` | `cas:attributes` 中的 `memberOf`，缺失时为空字符串 |
| `email_verified` | 固定为 `false` |

接口返回 UTF-8 JSON。访问令牌在有效期内可以重复调用用户信息接口。JSON 和重定向响应均禁止缓存。

### 5. 常见错误及排查

| HTTP 状态 | error | 排查方法 |
| --- | --- | --- |
| 400 | `invalid_authorization_request` | 核对客户端 ID、回调白名单、response_type、state 和 PKCE challenge |
| 400 | `missing_cas_browser_session` | 检查授权与 CAS 回调是否使用相同 HTTPS 域名，Cookie 路径是否覆盖回调地址 |
| 400 | `invalid_or_expired_flows` | 重新开始授权流程；检查会话有效期和容器是否重启 |
| 400 | `invalid_cas_flow` | 检查 CAS 回调中的 bridge_flow 参数是否与当前浏览器会话一致 |
| 400 | `invalid_cas_ticket` / `cas_INVALID_TICKET` | 检查 Ticket 格式、有效期和是否已消费 |
| 400 | `cas_INVALID_SERVICE` / `cas_UNAUTHORIZED_SERVICE` | 检查 CAS 服务登记及 service 参数是否一致 |
| 400 | `invalid_or_expired_codes` | 授权码已过期、已消费或服务已重启，请重新登录 |
| 400 | `invalid_grant` | 检查 redirect_uri 与原授权请求是否一致、code_verifier 是否正确 |
| 400 | `unsupported_grant_type` | 使用 authorization_code 授权类型 |
| 401 | `invalid_client` | 检查客户端 ID、原始密钥及 SHA-256 摘要 |
| 401 | `invalid_token` / `invalid_or_expired_tokens` | 检查 Bearer 请求头及访问令牌有效期 |
| 415 | `unsupported_media_type` | 令牌请求使用 application/x-www-form-urlencoded |
| 502 | `invalid_cas_response` / `cas_missing_user` | 检查 CAS 返回的 XML、命名空间、用户字段和大小限制 |
| 502 | `cas_bridge_unavailable` | 检查上游网络、DNS、TLS 证书、响应状态及超时 |
| 503 | `bridge_busy` | 检查并发请求数和存储预算；若 CAS 验证尚未开始，可在 Ticket 和会话有效期内重试；令牌兑换阶段可在授权码有效期内重试 |
| 503 | `bridge_not_configured` | 设置非空客户端密钥的 SHA-256 摘要后重新创建容器 |

如果 Casdoor 报告无法读取外部用户 ID，首先检查 User mapping 的 ID 是否设置为 `id`，并核对用户信息接口返回值。遇到多个容器实例造成会话失效时，应确保转接服务使用单个实例；当前内存状态未在实例之间共享。

## 五、配置与资源管理

### 1. 自动探测资源

服务启动时读取进程可用 CPU、CPU affinity、Linux cgroup v1/v2 的 CPU 配额、内存限制和剩余进程及线程数量配额（包括可访问的上级 cgroup）。未发现容器限制时，按照宿主机资源计算默认参数。资源探测仅在启动时执行；变更容器限制后应重启服务。存在进程数量配额时，自动参数为 DNS 等阻塞操作和健康检查预留必要的线程及进程数量。手动指定的线程数量超过启动时可用配额时，程序会拒绝启动。

以下参数均可设置为 `auto`，也可显式填写整数。JSON 配置中省略自动参数同样会启用自动计算。对应环境变量统一使用 `CAS_BRIDGE_` 前缀及大写字段名，例如 `CAS_BRIDGE_WORKER_THREADS`。

| JSON 字段 | 默认值 | 用途 |
| --- | --- | --- |
| `worker_threads` | auto | Tokio 工作线程；1 表示单线程运行时 |
| `blocking_threads` | auto | 最大阻塞工作线程数 |
| `request_limit` | auto | 并发 HTTP 请求处理数，不含健康检查 |
| `connection_limit` | auto | 同时接收的 TCP 连接数，包括健康检查 |
| `validation_limit` | auto | 并发 CAS 验证数 |
| `pool_max_idle_per_host` | auto | 每个上游主机的最大空闲连接数 |
| `store_shards` | auto | 每种状态存储的分片数，须为 2 的幂 |
| `flow_store_capacity` | auto | 登录会话数量上限 |
| `code_store_capacity` | auto | 授权码数量上限 |
| `token_store_capacity` | auto | 访问令牌数量上限 |
| `flow_store_max_bytes` | auto | 登录会话数据大小预算 |
| `code_store_max_bytes` | auto | 授权码用户信息大小预算 |
| `token_store_max_bytes` | auto | 访问令牌用户信息大小预算 |

可选的 Compose 容器资源配置：

```yaml
services:
  cas-bridge:
    cpus: 0.5
    mem_limit: 128m
```

上述限制会在程序启动时自动参与参数计算。内存预算主要约束保存的字符串及序列化用户信息，还需为存储索引、XML 解析、HTTP 缓冲区、内存分配器和运行时保留空间。容器内存上限应结合实际负载设置。启动日志包含探测到的资源和实际采用的并发、存储参数，不显示客户端凭据及部署端点地址。

### 2. 有效期、超时及输入限制

| JSON 字段 | 默认值 | 用途 |
| --- | ---: | --- |
| `flow_ttl_seconds` | 600 | 浏览器登录会话有效期（秒） |
| `code_ttl_seconds` | 60 | 一次性授权码有效期（秒） |
| `token_ttl_seconds` | 600 | 访问令牌有效期（秒） |
| `connect_timeout_seconds` | 5 | 上游连接超时（秒） |
| `upstream_timeout_seconds` | 10 | 上游请求超时（秒） |
| `body_timeout_seconds` | 10 | 请求体读取超时（秒） |
| `header_timeout_seconds` | 15 | HTTP 请求头读取超时（秒） |
| `write_timeout_seconds` | 15 | HTTP 响应连续无法写入时的超时（秒） |
| `max_header_bytes` | 65536 | HTTP/1.1 连接缓冲区大小上限（字节，最少 8192） |
| `shutdown_timeout_seconds` | 15 | 关闭监听后等待现有连接结束的最长时间（秒） |
| `pool_idle_timeout_seconds` | 30 | 空闲连接保留时间（秒） |
| `blocking_thread_keep_alive_seconds` | 5 | 空闲阻塞工作线程保留时间（秒） |
| `max_form_bytes` | 65536 | 表单及查询字符串大小限制（字节） |
| `max_parameters` | 64 | 单个表单或查询字符串中的最大参数数量 |
| `max_state_bytes` | 4096 | OAuth state 大小限制（字节） |
| `max_ticket_bytes` | 2048 | CAS Ticket 大小限制（字节） |
| `max_xml_bytes` | 1048576 | CAS XML 大小限制（字节） |
| `max_xml_nodes` | 32768 | XML 节点数限制 |
| `max_profile_bytes` | 16384 | 用户信息大小限制（字节） |
| `xml_blocking_threshold_bytes` | 32768 | 转交阻塞线程池解析 XML 的大小阈值（字节） |

安全选项 `require_pkce` 和 `bind_service_to_flow` 接受布尔值 `true` 或 `false`，默认均为 `false`。建议启用 S256 PKCE，并在 CAS 服务支持动态查询参数时启用会话地址绑定。完整配置参见 [compose.yaml](compose.yaml) 和 [config.example.json](config.example.json)。配置只在启动时加载。更新环境变量或文件后重新创建容器。

### 3. 安全与性能

- Tokio 和 Axum 提供异步 HTTP 服务；reqwest 共享连接池并通过 rustls 验证上游 HTTPS 证书，禁用上游重定向、代理及自动重试，避免重复提交一次性 CAS Ticket。
- 三种状态分别采用分片存储，使用密码学安全随机数生成 32 字节凭据，限制记录数量和数据大小。验证 CAS Ticket 前先预留授权码记录及其最大数据大小预算；容量不足时保留浏览器会话，不向 CAS 发送验证请求。验证失败或任务取消时归还预留容量，成功时按实际用户信息大小计算占用量。令牌兑换成功时原子消费授权码，校验失败或令牌存储容量不足时保留尚未过期的授权码。
- 清理任务在下一条记录到期或存储状态变化时唤醒，存储为空时休眠。集中到期的数据按批次清理，大型空哈希表释放预留容量。
- 限制 TCP 连接、并发请求、HTTP 请求头、表单参数及 XML 解析规模。连接读取请求头超时或响应持续无法写入时关闭。拒绝携带请求体的非令牌接口请求，并关闭未成功处理请求体的连接。服务关闭时等待现有连接结束，超时后终止剩余连接。较大的 XML 响应交由阻塞线程池处理。拒绝 DTD、实体声明、歧义认证结果及歧义用户标识。用户信息采用带大小限制的缓冲区序列化一次，包括 JSON 转义后的实际字节数，之后复用不可变字节数据。
- 会话、授权码和访问令牌均保存在进程内存中，容器重启后失效。使用单个实例部署；反向代理应根据实际负载限制请求速率及连接数。
- 如需诊断 CAS 属性，可设置 `capture_cas_user` 为指定用户标识，并配置私有的 `capture_directory`。Unix 系统上首次匹配的成功响应会保存为权限 0600 的 `last-cas-response.xml`，采用原子文件发布方式，已有文件不被覆盖。诊断文件写入失败时记录不含个人信息的错误提示，正常认证流程仍可继续。Compose 使用私有诊断数据卷。XML 可能包含个人信息，生产环境默认关闭此功能，并妥善保管诊断文件。

## 六、原生构建

安装稳定版 Rust 工具链后：

```sh
cargo test --locked --all-targets
cargo build --locked --release
cp config.example.json config.json
chmod 600 config.json
```

修改 `config.json` 中的部署参数，然后启动：

```sh
CAS_BRIDGE_CONFIG="$PWD/config.json" ./target/release/nwafu-cas-bridge
```

程序优先读取 `CAS_BRIDGE_CONFIG` 指定的 JSON 文件，未指定时尝试读取可执行文件所在目录的 `config.json`。同名环境变量优先于 JSON 配置。也可以完全通过环境变量启动。环境变量中的回调白名单使用 JSON 数组字符串，数值参数使用无符号整数，支持自动计算的参数还可使用 `auto`；布尔环境变量使用 `true` 或 `false`。

## 七、测试与发布

```sh
cargo test --locked --all-targets
cargo test --locked --release -- --ignored --nocapture
# 启动 Compose 服务后，在部署主机执行：
python3 scripts/measure.py
```

进程内基准测试测量并发用户信息请求的吞吐量和响应延迟；容器测试测量未压缩镜像大小、HTTP 健康接口吞吐量、延迟、闲置 CPU 使用率、RSS 和线程数量。实测性能受宿主机、资源配额及请求负载影响。

仓库提交 `Cargo.lock`，原生构建及容器构建均使用已锁定的 Rust 依赖版本。GitHub Actions 自动运行功能测试、静态代码分析、RustSec 依赖漏洞检查和性能测试，并在实际 CPU、内存及进程数量限制下验证容器资源探测功能。验证成功后，将 Linux amd64 镜像发布到 Docker Hub 的 `kenvix/cas-bridge`，包括版本标签和 `latest` 标签；GitHub Releases 提供 Linux x86-64 可执行文件、配置示例和 SHA-256 校验文件。
