# 接入外部 IdP（OAuth 2.1 / OIDC）

data-stack 是**资源服务器**：token 由外部 IdP 签发，平台只做校验。本文给出 Keycloak、Microsoft Entra ID、Auth0 的完整配置样例，以及三方共用的平台侧配置。

- 平台侧环境变量：见 [平台侧配置](#平台侧配置)
- 令牌要求（所有 IdP 通用）：见 [令牌契约](#令牌契约)
- 按 IdP 跳转：[Keycloak](#keycloak) · [Entra ID](#entra-id) · [Auth0](#auth0)

---

## 平台侧配置

```bash
export DS_AUTH_ENABLED=true
export DS_AUTH_PRESET=keycloak          # keycloak | entra | auth0 | generic
export DS_ISSUER=...                    # 必须与 token 的 iss 声明逐字符一致
export DS_CLIENT_ID=data-stack
export DS_CLIENT_SECRET=...             # 只有浏览器登录流程（授权码换 token）需要
export DS_AUDIENCE=data-stack           # 留空 = 不校验 aud（不推荐）
export DS_WORKSPACE_CLAIM=tenant        # 携带工作区绑定的 claim 名
export DS_ROLE_CLAIM=roles              # 携带角色的 claim 名
export DS_SCOPES="openid profile email datastack:query datastack:read"
export DS_PUBLIC_URL=http://127.0.0.1:8899   # 决定 redirect_uri = <PUBLIC_URL>/auth/callback
export DS_SESSION_TTL=28800

ds serve --db data-stack.db --addr 127.0.0.1:8899
```

> `DS_SCOPES` 会原样出现在 authorize 请求里。`openid` 缺失时平台会自动补上。
> 自定义 scope（`datastack:*`）必须在 IdP 侧登记，否则授权请求会被拒（`invalid_scope`）。

### 端点解析方式

| 预设 | `DS_ISSUER` 形如 | 端点来源 |
|---|---|---|
| `keycloak` | `https://kc.example.com/realms/demo` | 固定路径拼接，**不联网** |
| `auth0` | `https://<tenant>.auth0.com/` | 固定路径拼接，**不联网** |
| `entra` | `https://login.microsoftonline.com/<tenant-id>/v2.0` | OIDC discovery |
| `generic` | 任意 OIDC issuer | OIDC discovery |

启动时会打印实际使用的端点，确认一下即可：

```
鉴权已启用: preset=keycloak issuer=https://kc.example.com/realms/demo jwks=https://kc.example.com/realms/demo/protocol/openid-connect/certs
```

`GET /auth/config` 也能看到解析结果（不含密钥）：

```json
{
  "enabled": true,
  "preset": "keycloak",
  "issuer": "https://kc.example.com/realms/demo",
  "redirect_uri": "http://127.0.0.1:8899/auth/callback",
  "endpoints": { "jwks": "...", "token": "...", "source": "preset" }
}
```

---

## 令牌契约

无论哪个 IdP，平台校验 token 时要求：

| 要求 | 说明 |
|---|---|
| 签名算法 | **只接受非对称**：RS256/384/512、PS256/384/512、ES256/384、EdDSA。`alg: none` 与 HS* 直接拒绝。 |
| `exp` | 必需，且在将来（允许 30 秒 leeway）。 |
| `iss` | 必须与 `DS_ISSUER` **完全一致**（含末尾斜杠与否，务必逐字符比对）。 |
| `aud` | 当 `DS_AUDIENCE` 非空时校验；为空则跳过（不建议）。 |
| `sub` | 必需，作为主体标识写入审计日志。 |
| 角色 | 读 `DS_ROLE_CLAIM`（默认 `roles`）、Keycloak 的 `realm_access.roles`、以及 `groups`。取值：`admin`/`developer`/`analyst`/`auditor`/`viewer`，也接受 `data-stack-admin` 这类前缀写法。 |
| 作用域 | 读 `scope`（空格分隔字符串）、`scp` 或 `permissions`（数组）。接受 `datastack:query` 与短写 `query`。 |
| 工作区 | 读 `DS_WORKSPACE_CLAIM`（默认 `tenant`）；存在则 token 只能访问同名/同 id 的工作区，越界 403。 |

**角色 → 作用域映射**（角色自带的 scope 会与 token 里显式 scope 合并）：

| 角色 | 作用域 |
|---|---|
| `admin` | read, write, admin, query, audit, mcp |
| `developer` | read, write, query, mcp |
| `analyst` | read, query, mcp |
| `auditor` | read, audit |
| `viewer` | read |

**路由所需作用域**：

| 路由 | 作用域 |
|---|---|
| `POST .../query`、`.../metric-query` | `datastack:query` |
| `GET .../query-logs`、`.../mcp-logs` | `datastack:audit` |
| `POST .../sync`、`.../classify` | `datastack:admin` |
| `POST /mcp` | `datastack:mcp` |
| 其余 `GET` | `datastack:read` |
| 其余写方法 | `datastack:write` |

> 一个 token 既没有可识别角色、也没有任何 `datastack:*` scope 时，平台返回 **403**（`token for ... carries neither a known role nor a datastack scope`），而不是放行。

### 最小可用 token（自测用）

```json
{
  "iss": "https://kc.example.com/realms/demo",
  "aud": "data-stack",
  "sub": "alice",
  "email": "alice@example.com",
  "name": "Alice",
  "tenant": "default",
  "roles": ["analyst"],
  "scope": "openid profile datastack:query",
  "iat": 1700000000,
  "exp": 1700003600
}
```

---

## Keycloak

以 Keycloak 24+ 为例。

### 1. 建 realm

Admin Console → **Create realm** → Realm name `demo`。
于是 `DS_ISSUER=https://<kc-host>/realms/demo`。

### 2. 建 client

**Clients → Create client**

| 字段 | 值 |
|---|---|
| Client type | `OpenID Connect` |
| Client ID | `data-stack` |
| Name | data-stack |
| Client authentication | **On**（浏览器登录要换 token，需要 client secret） |
| Standard flow | **On** |
| Direct access grants | Off（除非要 password 模式拿 token） |
| Valid redirect URIs | `http://127.0.0.1:8899/auth/callback` |
| Web origins | `http://127.0.0.1:8899`（浏览器跨域调用时需要） |

建好后在 **Credentials** 页复制 **Client secret** → `DS_CLIENT_SECRET`。

### 3. 建角色

**Realm roles → Create role**，建 5 个（与平台角色同名）：
`admin`、`developer`、`analyst`、`auditor`、`viewer`。

### 4. 建自定义 scope（可选但推荐）

**Client scopes → Create client scope**，建 `datastack:query`（类型可选 *Optional*）。
然后在 `data-stack` client 的 **Client scopes** 页把它加为 **Optional client scope**。

> 平台把 `DS_SCOPES` 原样放进 authorize 请求。若 IdP 未登记这些 scope，授权请求会被拒 `invalid_scope`。两种做法二选一：把 `datastack:*` 在 IdP 登记为 optional scope；或者只用角色授权，把 `DS_SCOPES` 收敛为 `openid profile email`（角色已能映射出全部所需 scope）。

### 5. 把角色放进 token

Keycloak 默认只把 realm 角色放进 **access token** 的 `realm_access.roles`，而平台同时读 access token 和 id token，并且识别 `realm_access.roles`，所以**开箱即用**。

若希望角色出现在 id token 里（例如前端要读），可以加一个 mapper：

**Client scopes → roles → Mappers → Add mapper → By configuration → User Realm Role**

| 字段 | 值 |
|---|---|
| Name | realm roles |
| Token Claim Name | `roles` |
| Claim JSON Type | `String`（数组） |
| Add to ID token | **On** |
| Add to access token | **On** |
| Add to userinfo | On |
| Multivalued | **On** |

### 6. 工作区绑定（多租户）

把 realm 角色或用户属性映射成 `tenant` claim。例如给用户设属性 `tenant=default`，再建 mapper：

**Client scope → Mappers → User Attribute**

| 字段 | 值 |
|---|---|
| Name | tenant |
| User Attribute | `tenant` |
| Token Claim Name | `tenant` |
| Claim JSON Type | `String` |
| Add to ID token | On |
| Add to access token | **On** |

> 若一个 token 只应访问一个工作区，就配这个 claim；不配则 token 可访问所有工作区（`tenant` 缺失 = 不绑定）。

### 7. 平台侧

```bash
export DS_AUTH_ENABLED=true
export DS_AUTH_PRESET=keycloak
export DS_ISSUER=https://kc.example.com/realms/demo
export DS_CLIENT_ID=data-stack
export DS_CLIENT_SECRET=<from Credentials>
export DS_AUDIENCE=                     # Keycloak 的 aud 通常是 "account"，留空不校验
export DS_WORKSPACE_CLAIM=tenant
export DS_ROLE_CLAIM=roles
export DS_SCOPES="openid profile email"
export DS_PUBLIC_URL=http://127.0.0.1:8899
```

### 8. 取 token 验证

```bash
# 授权码模式（浏览器）——或直接 password 模式快速自测（需在 client 打开 Direct access grants）
TOKEN=$(curl -s -X POST "https://kc.example.com/realms/demo/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=data-stack -d client_secret=<secret> \
  -d username=alice -d password=<pw> -d scope="openid profile" | jq -r .access_token)

ds auth whoami "$TOKEN"          # 本地校验并打印 Principal
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8899/api/workspaces
```

---

## Entra ID

Azure Portal → **Microsoft Entra ID → App registrations → New registration**。

### 1. 注册应用

| 字段 | 值 |
|---|---|
| Name | data-stack |
| Supported account types | 按需（单租户最简） |
| Redirect URI | **Web** → `http://127.0.0.1:8899/auth/callback` |

记下 **Application (client) ID** → `DS_CLIENT_ID`，**Directory (tenant) ID** → 用于拼 `DS_ISSUER`：

```
DS_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
```

> **必须带 `/v2.0`**。Entra 的 v1 端点 `iss` 形如 `https://sts.windows.net/<tid>/`，与 v2 不同，配置不一致会报 `issuer does not match`。

### 2. 建 client secret

**Certificates & secrets → Client secrets → New client secret** → 复制 **Value**（不是 Secret ID）→ `DS_CLIENT_SECRET`。

### 3. 建 App roles

**App roles → Create app role**，建 5 个：

| Display name | Value（必须与平台角色同名） | Allowed member types |
|---|---|---|
| Admin | `admin` | Users/Groups |
| Developer | `developer` | Users/Groups |
| Analyst | `analyst` | Users/Groups |
| Auditor | `auditor` | Users/Groups |
| Viewer | `viewer` | Users/Groups |

然后在 **Enterprise applications → data-stack → Users and groups** 里把用户/组分配到这些角色。

> 未分配角色的用户拿到的 token 里没有 `roles`，平台会返回 403。

### 4. 建自定义 scope（如果要按 scope 授权）

**Expose an API → Application ID URI**（默认 `api://<client-id>`，可改成 `api://data-stack`）→ **Add a scope**：

| Scope name | Who can consent |
|---|---|
| `datastack:read` | Admins and users |
| `datastack:query` | Admins and users |
| `datastack:write` | Admins only |
| `datastack:admin` | Admins only |
| `datastack:audit` | Admins only |
| `datastack:mcp` | Admins and users |

平台把 `DS_SCOPES` 原样放进 authorize 请求，所以要写成带前缀的完整形式：

```bash
export DS_SCOPES="openid profile email api://data-stack/datastack:query api://data-stack/datastack:read"
```

### 5. audience 与 claims

| 设置 | 位置 | 值 |
|---|---|---|
| `accessTokenAcceptedVersion` | 应用清单（Manifest） | `2`（否则 access token 的 `iss` 是 v1 格式） |
| `DS_AUDIENCE` | 平台侧 | `api://data-stack`（即 Application ID URI）；若没设 URI，用 `<client-id>` |

**可选声明**：**Token configuration → Add optional claim** → 选 **Access** 或 **ID** token → 勾 `email`、`preferred_username`、`groups`。

### 6. 工作区绑定

Entra 没有现成的 `tenant` claim。两种做法：

- **用 `groups`**：Entra 的 `groups` 始终是**数组**，而工作区绑定只接受字符串值，所以配 `DS_WORKSPACE_CLAIM=groups` 不会生效（等于不绑定）。若想让它生效，需要改平台侧的 claim 提取逻辑，当前版本不支持。
- **推荐**：不设工作区绑定（`DS_WORKSPACE_CLAIM=` 留空），用 scope/角色控制权限，工作区隔离交给平台自身的 workspace 归属校验。

> 若确实要按租户绑定，可在 **Token configuration → Add optional claim** 里加 `tid`（单值字符串），然后 `DS_WORKSPACE_CLAIM=tid`，并把工作区命名/ID 与租户 ID 对齐。

### 7. 平台侧

```bash
export DS_AUTH_ENABLED=true
export DS_AUTH_PRESET=entra
export DS_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
export DS_CLIENT_ID=<application-client-id>
export DS_CLIENT_SECRET=<client-secret-value>
export DS_AUDIENCE=api://data-stack
export DS_ROLE_CLAIM=roles
export DS_WORKSPACE_CLAIM=             # 留空 = 不绑定
export DS_SCOPES="openid profile email api://data-stack/datastack:query api://data-stack/datastack:read"
export DS_PUBLIC_URL=http://127.0.0.1:8899
```

`DS_AUTH_PRESET=entra` 走 OIDC discovery：平台启动时会拉
`https://login.microsoftonline.com/<tenant-id>/v2.0/.well-known/openid-configuration`，所以**服务端必须能出网**。离线环境请改用 `generic` 并手写端点（见下文「离线/内网 IdP」）。

### 8. 取 token 验证

```bash
TOKEN=$(curl -s -X POST "https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token" \
  -d grant_type=client_credentials -d client_id=<client-id> -d client_secret=<secret> \
  -d scope="api://data-stack/.default" | jq -r .access_token)
# 注意：client_credentials 的 token 没有 sub 只有 oid，平台要求 sub —— 见下方说明
```

> **重要**：`client_credentials`（应用身份）签发的 token **没有 `sub`**，只有 `oid`/`appid`。平台要求 `sub` 作为主体标识，所以这种 token 会被拒（`token is missing the sub claim`）。
> 请使用**用户身份**的 token：授权码流程、或 `grant_type=password`（ROPC，需在应用里开启并给用户授权）。
> 若确实需要服务身份（CI/定时任务），当前版本未内置 `oid`→`sub` 的映射，需要自行扩展 `verify.rs` 的 claim 提取，或改用 Keycloak 客户端凭证（Keycloak 会签发带 `sub` 的 token）。

---

## Auth0

Auth0 Dashboard。

### 1. 建 API

**Applications → APIs → Create API**

| 字段 | 值 |
|---|---|
| Name | data-stack API |
| Identifier | `https://api.datastack.local`（这就是 `aud`，也是 `DS_AUDIENCE`） |
| Signing Algorithm | **RS256** |

**Settings → RBAC Settings** 打开 **Enable RBAC** 与 **Add Permissions in the Access Token**。
然后在 **Permissions** 页加：

```
datastack:read
datastack:query
datastack:write
datastack:admin
datastack:audit
datastack:mcp
```

> 打开 *Add Permissions in the Access Token* 后，access token 会带 `permissions` 数组，平台会读它。这是 Auth0 最省事的授权方式。

### 2. 建 Application

**Applications → Applications → Create Application → Regular Web Application**

| 字段 | 值 |
|---|---|
| Allowed Callback URLs | `http://127.0.0.1:8899/auth/callback` |
| Allowed Logout URLs | `http://127.0.0.1:8899/` |
| Allowed Web Origins | `http://127.0.0.1:8899` |
| Grant Types | Authorization Code（默认已勾）；如需快速自测再勾 Password |

记下 **Domain**、**Client ID**、**Client Secret**。

```
DS_ISSUER=https://<tenant>.auth0.com/
DS_CLIENT_ID=<client-id>
DS_CLIENT_SECRET=<client-secret>
DS_AUDIENCE=https://api.datastack.local
```

> `DS_ISSUER` 末尾的 `/` 要与 token 的 `iss` 一致。Auth0 的 `iss` 形如 `https://<tenant>.auth0.com/`（带斜杠）。

### 3. 把角色/权限放进 token

**推荐：用 Permissions**（上一步已开 *Add Permissions in the Access Token*）。
在 **User Management → Users → 某用户 → Permissions** 里给用户分配 `datastack:query` 等权限。

**或者用 Roles**：**User Management → Roles → Create Role**，建 `admin`/`developer`/`analyst`/`auditor`/`viewer`，然后在 **Actions → Flows → Login** 里加一个 Action 把角色写进 token。

> ⚠️ Auth0 的 **自定义 claim 必须以 URL 命名空间为键**（如 `https://datastack/roles`），否则会被静默丢弃。平台的 `lookup_path` 支持**精确键名匹配**，所以把 `DS_ROLE_CLAIM` 写成那个完整 URL 即可：
>
> ```bash
> export DS_ROLE_CLAIM="https://datastack/roles"
> ```

Action 代码示例（Login flow）：

```javascript
exports.onExecutePostLogin = async (event, api) => {
  const roles = (event.authorization?.roles || []).map((r) => r.toLowerCase());
  if (roles.length) {
    api.accessToken.setCustomClaim("https://datastack/roles", roles);
    api.idToken.setCustomClaim("https://datastack/roles", roles);
  }
  // 工作区绑定（可选）
  const tenant = event.user.app_metadata?.tenant;
  if (tenant) {
    api.accessToken.setCustomClaim("https://datastack/tenant", tenant);
    api.idToken.setCustomClaim("https://datastack/tenant", tenant);
  }
};
```

对应平台侧：

```bash
export DS_ROLE_CLAIM="https://datastack/roles"
export DS_WORKSPACE_CLAIM="https://datastack/tenant"
```

### 4. 平台侧

```bash
export DS_AUTH_ENABLED=true
export DS_AUTH_PRESET=auth0
export DS_ISSUER=https://<tenant>.auth0.com/
export DS_CLIENT_ID=<client-id>
export DS_CLIENT_SECRET=<client-secret>
export DS_AUDIENCE=https://api.datastack.local
export DS_ROLE_CLAIM="https://datastack/roles"
export DS_WORKSPACE_CLAIM="https://datastack/tenant"
export DS_SCOPES="openid profile email"
export DS_PUBLIC_URL=http://127.0.0.1:8899
```

> 平台在 `auth0` 预设下会把 `DS_AUDIENCE` 自动加进 authorize 请求的 `audience` 参数——Auth0 只有在请求里带 `audience` 时才会签发 **JWT access token**（否则是不透明 token，无法本地校验）。

### 5. 取 token 验证

```bash
TOKEN=$(curl -s -X POST "https://<tenant>.auth0.com/oauth/token" \
  -H 'Content-Type: application/json' \
  -d '{"grant_type":"password","username":"alice@example.com","password":"<pw>",
       "client_id":"<client-id>","client_secret":"<secret>",
       "audience":"https://api.datastack.local","scope":"openid profile datastack:query"}' \
  | jq -r .access_token)

ds auth whoami "$TOKEN"
```

---

## 离线 / 内网 IdP

`entra` 与 `generic` 需要服务端出网做 discovery。若 IdP 在内网不可达、或想省一次网络往返，用 `generic` 预设并在平台上手动指定端点：

```rust
// 代码内构造（AuthService::with_endpoints）
let endpoints = ProviderEndpoints {
    issuer: "https://idp.internal/realms/demo".into(),
    authorize_endpoint: "https://idp.internal/realms/demo/auth".into(),
    token_endpoint: "https://idp.internal/realms/demo/token".into(),
    jwks_uri: "https://idp.internal/realms/demo/jwks".into(),
    userinfo_endpoint: String::new(),
    end_session_endpoint: String::new(),
    source: "manual".into(),
};
let auth = AuthService::with_endpoints(cfg, endpoints, store);
```

> `keycloak` 与 `auth0` 预设本身就是**纯路径拼接、零网络**，内网 Keycloak 直接用即可。

---

## 常见问题排查

| 现象 | 原因 | 处理 |
|---|---|---|
| `401 token issuer does not match` | `DS_ISSUER` 与 token `iss` 不一致 | 打印 token payload 比对（`ds auth whoami` 会显示）；注意 Entra 的 `/v2.0`、Auth0 的末尾 `/` |
| `401 token audience does not match` | `DS_AUDIENCE` 与 `aud` 不一致 | Auth0 填 API Identifier；Entra 填 Application ID URI |
| `401 token has expired` | 时钟偏差或 token 太旧 | 平台允许 30s leeway；检查服务器时钟 |
| `401 algorithm 'HS256' is not accepted` | 用了对称算法 | IdP 上把签名算法设为 RS256 |
| `401 unknown signing key 'xxx'` | `kid` 不在 JWKS 里 | 平台已自动刷新一次；确认 IdP 的 JWKS URI 正确、密钥未禁用 |
| `403 principal lacks scope 'datastack:query'` | token 没有对应 scope/角色 | 检查 IdP 是否把角色/权限放进 **access token**（不是只有 id token） |
| `403 token ... carries neither a known role nor a datastack scope` | token 里既没角色也没 scope | 在 IdP 上给用户分配角色/权限；确认 `DS_ROLE_CLAIM` 拼写 |
| `403 ... bound to workspace 'a' and may not access 'b'` | 工作区绑定生效 | 用对应工作区的 token，或去掉 `DS_WORKSPACE_CLAIM` |
| `401 token is missing the sub claim` | 用了 `client_credentials` | 改用用户身份 token |
| `invalid_scope`（IdP 返回） | `DS_SCOPES` 里的 scope 没在 IdP 登记 | 在 IdP 建 scope，或把 `DS_SCOPES` 收敛为 `openid profile email` |
| 启动报 `discovery ... connection refused` | 平台连不上 IdP | 内网场景改用 `keycloak`/`auth0` 预设或 `with_endpoints` |

**快速自检顺序**：

```bash
ds auth show                                   # 1) 端点解析是否符合预期
ds auth whoami "$TOKEN"                        # 2) token 能否本地校验通过
curl -s -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8899/auth/me                # 3) 服务端看到的 Principal
curl -s -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8899/api/workspaces         # 4) 实际业务请求
```

鉴权失败会写进 `auth_logs` 表（`token_rejected` / `token_accepted` / `login_succeeded` / `login_failed`），排查时可查：

```bash
sqlite3 data-stack.db "select created_at, subject, event, ok, detail from auth_logs order by created_at desc limit 20"
```
