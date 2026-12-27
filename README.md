# data-stack

参考 Bytebase 设计思路的**多工作区数据治理平台**，纯 Rust 实现。覆盖：数据实例（多类型数据源）、数据库与库表元数据同步、受控数据访问、语义管理、数据分类分级，以及 MCP server。

## 架构

Cargo workspace，8 个 crate，依赖自下而上单向：

```
crates/
  ds-core        领域模型 + SQL 策略 + 鉴权词汇（Principal/Scope/AuthConfig）
  ds-store       SQLite 持久化、迁移、租户隔离（所有表带 workspace_id）
  ds-connector   多引擎连接器：sqlite / mysql / postgres / clickhouse / doris / starrocks / oceanbase / tidb / demo
  ds-service     业务编排：工作区、实例、同步、访问、分类、语义
  ds-auth        OAuth 2.1 资源服务器：OIDC 发现、JWKS 缓存、JWT 校验、PKCE 登录
  ds-mcp         MCP server（JSON-RPC 2.0，stdio + HTTP 共用同一 handler）
  ds-server      axum REST API + POST /mcp + 鉴权中间件
  ds-cli         二进制 `ds`
```

依赖方向：`ds-core ← ds-store ← {ds-service, ds-auth} ← {ds-mcp, ds-server} ← ds-cli`。
REST 与 MCP 都只做协议转换，全部逻辑在 `ds-service`，因此两条通道行为完全一致。

## 快速开始

```bash
# 1) 写入演示数据（工作区 / demo 实例 / 同步 / 分类规则 / 语义模型）
cargo run -p ds-cli -- seed --db demo.db

# 2) 启动 REST + MCP(HTTP)
cargo run -p ds-cli -- serve --db demo.db --addr 127.0.0.1:8899

# 3) 或者用 stdio 跑 MCP（给 MCP 客户端接入）
cargo run -p ds-cli -- mcp --db demo.db --workspace default
```

> 首次构建需要能访问 crates 源。本仓库自带 `.cargo-home/config.toml`（rsproxy 镜像），
> 在沙箱环境下用 `CARGO_HOME=$PWD/.cargo-home cargo build` 即可。

## 核心概念

| 概念 | 说明 |
|---|---|
| **Workspace** | 租户边界。所有实体（实例/库/表/分类/语义/授权/日志）都带 `workspace_id`，跨工作区访问一律 404。`strict_mode=true` 时，超出授权级别的 L4+ 列直接拒绝而非脱敏。 |
| **Instance** | 数据源。**可执行**：`sqlite`、`mysql`、`postgres`、`clickhouse`、`doris`、`starrocks`、`oceanbase`、`tidb`、`demo`；**占位**（返回 UNSUPPORTED）：`snowflake`、`bigquery`、`http_sql`。 |
| **Engine 家族** | `tidb`/`oceanbase`/`doris`/`starrocks` 均走 MySQL 协议，复用同一个驱动，按引擎定制系统库过滤；`clickhouse` 走 HTTP 接口（默认 8123，`FORMAT JSON` 取结果）。默认端口：clickhouse 8123、doris/starrocks 9030、oceanbase 2881、tidb 4000。 |
| **Database** | 实例内的库。单文件引擎（sqlite/demo）固定一个。带 `sync_status` / `last_synced_at` / `table_count`。 |
| **Table / Column** | 同步得到的目录。列上挂三类治理标注：`sensitivity`(L1–L5)、`mask_strategy`、`semantic_type`，重新同步时按 `schema.table.column` 保留。 |
| **Classification** | 分类规则：正则匹配列名/注释 → 敏感级别 + 脱敏策略 + 优先级。高优先级优先，同优先级取更敏感。 |
| **SemanticModel / Field / Metric** | 语义层。模型绑定一张表；字段标 dimension/measure/identifier/time_dimension/metric；指标 = 表达式 + 聚合方式 + 同义词，可编译成 SQL 直接查询。 |
| **AccessGrant** | 列级授权：主体 + 库 + 可见最高敏感级别 + 是否允许写 + 过期时间。 |
| **QueryLog / McpLog** | 审计：语句、身份、状态、脱敏列、耗时。 |
| **Principal** | 调用方身份（Bearer JWT 或会话 cookie 解析而来）：`subject`、`email`、`workspace` 绑定、`roles`、`scopes`。 |

## 数据访问链路

一次 `query` 依次经过 6 道关卡（`ds-service/src/access.rs`）：

1. 解析工作区/数据库/实例 —— 不匹配即 404
2. `dangerous_reason()` 拦截 `INTO OUTFILE`、`LOAD_FILE`、`ATTACH DATABASE`、`dblink` 等
3. 语句分类（`ds-core/src/policy.rs`）：`WITH ... INSERT` 判为写；无法判定 → 拒绝
4. 非读语句需要 `grant.allow_write` **且** 实例非只读
5. 注入 `LIMIT max_rows+1` 检测截断，返回前丢弃多余行
6. 按 grant 的 `max_level` 决定哪些列需要脱敏（`full/last4/edge/email/null`）

每一步的放行与拒绝都会落一条 `query_logs`。

## REST API

统一错误信封：`{ "error": { "code": "NOT_FOUND", "message": "..." } }`，HTTP 状态码见 `DsError::http_status()`。

```
GET    /api/health
GET    /api/engines

GET    /api/workspaces
POST   /api/workspaces                      {name, title?, description?}
GET    /api/workspaces/{ws}
PATCH  /api/workspaces/{ws}                 {title?, description?, strict_mode?}
DELETE /api/workspaces/{ws}
GET    /api/workspaces/{ws}/summary

GET    /api/workspaces/{ws}/instances
POST   /api/workspaces/{ws}/instances       {name, engine, host?, port?, username?, password?, database?, options?, read_only?}
GET    /api/workspaces/{ws}/instances/{i}
PATCH  /api/workspaces/{ws}/instances/{i}
DELETE /api/workspaces/{ws}/instances/{i}
POST   /api/workspaces/{ws}/instances/{i}/ping
POST   /api/workspaces/{ws}/instances/{i}/sync     # 发现数据库 + 同步全部元数据

GET    /api/workspaces/{ws}/databases?instance=x
GET    /api/workspaces/{ws}/databases/{db}
DELETE /api/workspaces/{ws}/databases/{db}
POST   /api/workspaces/{ws}/databases/{db}/sync
GET    /api/workspaces/{ws}/databases/{db}/tables
GET    /api/workspaces/{ws}/databases/{db}/outline   # 表 + 列一次性返回
POST   /api/workspaces/{ws}/databases/{db}/classify

GET    /api/workspaces/{ws}/tables/{table}
GET    /api/workspaces/{ws}/tables/{table}/columns
PATCH  /api/workspaces/{ws}/tables/{table}/columns/{col}/classification
                                     {classification?, level?, mask_strategy?}

POST   /api/workspaces/{ws}/query    {database, sql, caller?, max_rows?}
GET    /api/workspaces/{ws}/query-logs?limit=50
GET    /api/workspaces/{ws}/mcp-logs?limit=50

GET    /api/workspaces/{ws}/grants
POST   /api/workspaces/{ws}/grants   {principal, database?, max_level, allow_write?, expires_at?}
DELETE /api/workspaces/{ws}/grants/{id}

GET    /api/workspaces/{ws}/classifications
POST   /api/workspaces/{ws}/classifications     {name, level, column_pattern, mask_strategy, priority?, comment_pattern?, description?, enabled?}
PATCH  /api/workspaces/{ws}/classifications/{name}
DELETE /api/workspaces/{ws}/classifications/{name}
POST   /api/workspaces/{ws}/classify            # 整个工作区跑分类

GET    /api/workspaces/{ws}/semantic-models
POST   /api/workspaces/{ws}/semantic-models     {table, name, description?}
GET    /api/workspaces/{ws}/semantic-models/{model}
DELETE /api/workspaces/{ws}/semantic-models/{model}
POST   /api/workspaces/{ws}/semantic-models/{model}/fields    {column, name, semantic_type, expression?, unit?, ordinal?}
DELETE /api/workspaces/{ws}/semantic-models/{model}/fields/{field}
POST   /api/workspaces/{ws}/semantic-models/{model}/metrics   {name, expression, aggregation, display_name?, synonyms?}
DELETE /api/workspaces/{ws}/semantic-models/{model}/metrics/{metric}
POST   /api/workspaces/{ws}/metric-query        {metric, caller?, limit?}

POST   /mcp                                     # JSON-RPC 2.0

# OAuth 2.1 / 鉴权（公开，不需 token）
GET    /auth/config                            # 非敏感 provider 配置
GET    /auth/login?return_to=/ui               # 303 重定向到 IdP（PKCE S256）
GET    /auth/callback?code=&state=             # 换 token、建会话、下 cookie
POST   /auth/logout                            # 注销会话
GET    /auth/logout-idp                        # 重定向到 IdP end-session
GET    /auth/me                                # 当前调用方身份
GET    /.well-known/oauth-protected-resource   # RFC 9728 资源元数据
```

## MCP

`POST /mcp`（HTTP）或 `ds mcp`（stdio）暴露 13 个工具：

| 工具 | 作用 |
|---|---|
| `list_workspaces` | 列出工作区 |
| `describe_workspace` | 工作区概览计数 |
| `list_instances` | 列出数据实例 |
| `list_databases` | 列出数据库（可按实例过滤） |
| `sync_schema` | 触发元数据同步（实例或单库） |
| `get_schema` | 整库大纲 / 单表列详情 |
| `query_database` | 受控 SQL（分级脱敏 + 审计） |
| `classify_database` | 运行分类分级（单库或全工作区） |
| `list_classifications` | 列出分类规则 |
| `list_semantic_models` | 列出/查看语义模型 |
| `query_metric` | 按指标名查询，编译为聚合 SQL |
| `list_grants` | 列出列级授权 |
| `query_audit_log` | 查看审计日志 |

示例：

```bash
curl -s -X POST http://127.0.0.1:8899/mcp -H 'Content-Type: application/json' -d '{
  "jsonrpc":"2.0","id":1,"method":"tools/call",
  "params":{"name":"query_database","arguments":{
    "workspace":"default","database":"demo","sql":"SELECT * FROM users"}}}'
# -> phone 被脱敏为 *******8000，email 为 z***@***********
```

响应同时给 `content[0].text`（字符串）与 `structuredContent`（结构化），失败时 `isError=true` 且 `error.code` 为 `PERMISSION_DENIED` 等稳定码。

## CLI

```bash
ds serve  [--addr 127.0.0.1:8899] [--db data-stack.db] [--workspace <默认工作区>]
ds mcp    [--db data-stack.db] [--workspace <默认工作区>] [--caller <身份>]
ds seed   [--db data-stack.db]

ds ws list | create <name> | show <ws> | delete <ws>
ds inst list <ws> | add <ws> --name n --engine sqlite|mysql|postgres|demo --host h --port p \
                      --user u --password p --database d [--read-write]
        | rm <ws> <instance> | ping <ws> <instance>
ds db   list <ws> [--instance i] | sync <ws> <instance|database>
ds query <ws> <database> <sql> [--caller c] [--max-rows n]
ds classify list <ws> | run <ws> [database]
ds logs <ws> [--limit n]
ds auth show | login [--return-to p] | whoami <token> | logout
```

## OAuth 2.1 鉴权（外部 IdP）

平台是纯 **OAuth 2.1 资源服务器**：不签发 token，只校验外部 IdP（Keycloak / Microsoft Entra ID / Auth0 / 任意 OIDC）签发的 token。

> 📖 **三个 IdP 的逐步配置样例（client / scope / 角色 mapper / 排错表）见 [`docs/auth-idp-setup.md`](docs/auth-idp-setup.md)。**

### 开关与配置

鉴权默认关闭（关闭时所有请求按匿名 admin 处理，方便本地开发）。启用：

```bash
export DS_AUTH_ENABLED=true
export DS_AUTH_PRESET=keycloak          # keycloak | entra | auth0 | generic | mock
export DS_ISSUER=https://kc.example.com/realms/demo   # 必须与 token 的 iss 完全一致
export DS_CLIENT_ID=data-stack
export DS_CLIENT_SECRET=...             # 仅浏览器登录流程需要
export DS_AUDIENCE=data-stack           # 留空则不校验 aud
export DS_WORKSPACE_CLAIM=tenant        # token 中携带工作区绑定的 claim 名
export DS_ROLE_CLAIM=roles              # token 中携带角色的 claim 名
export DS_PUBLIC_URL=https://ds.example.com
ds serve --db data-stack.db --addr 127.0.0.1:8899
```

### 预设与发现

| 预设 | issuer 形如 | 端点来源 |
|---|---|---|
| `keycloak` | `https://kc/realms/<realm>` | 固定路径 `protocol/openid-connect/{auth,token,certs}`，**无需网络** |
| `auth0` | `https://<tenant>.auth0.com/` | 固定路径 `authorize` / `oauth/token` / `.well-known/jwks.json` |
| `entra` | `https://login.microsoftonline.com/<tenant>/v2.0` | OIDC discovery |
| `generic` | 任意 OIDC issuer | OIDC discovery `/.well-known/openid-configuration` |

### 校验策略

- **算法白名单**：只接受非对称算法 RS/PS/ES/EdDSA；`alg: none` 与 HS* 直接拒绝（防算法混淆攻击）。
- **JWKS 缓存**：默认 5 分钟；遇到未知 `kid` 强制刷新一次（密钥轮换），仍无则拒。
- **声明校验**：`exp` 必需且在将来（30s leeway）、`iss` 必须完全匹配、配了 `audience` 就校验 `aud`、`nbf` 校验。
- **角色/作用域提取**：`roles` 或 `role_claim`、Keycloak `realm_access.roles`、`groups`；`scope` 空格分隔、`scp`/`permissions` 数组。

| 角色 | 隐含作用域 |
|---|---|
| `admin` | read, write, admin, query, audit, mcp |
| `developer` | read, write, query, mcp |
| `analyst` | read, query, mcp |
| `auditor` | read, audit |
| `viewer` | read |

### 路由授权

中间件（`ds-server/src/auth_layer.rs`）按路径+方法推导所需作用域：

| 路由 | 需要 |
|---|---|
| `/api/workspaces/.../query`、`/metric-query` | `datastack:query` |
| `.../query-logs`、`/mcp-logs` | `datastack:audit` |
| `.../sync`、`/classify` | `datastack:admin` |
| `/mcp` | `datastack:mcp` |
| `GET` 其余 | `datastack:read` |
| 非 GET 其余 | `datastack:write` |

另外校验 **工作区绑定**：token 的 `tenant`（或配置的 claim）只能访问对应工作区，越界返回 403。

### 两种凭证

1. **Bearer JWT**（API / MCP 客户端）：`Authorization: Bearer <jwt>`，调用 IdP 拿 token。
2. **会话 cookie**（浏览器）：`GET /auth/login` → IdP → `GET /auth/callback` → 服务端会话（`auth_sessions` 表）+ `HttpOnly; SameSite=Lax` cookie，可随时注销。

### 401 质询与资源元数据

未带/带错 token 时返回：

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer realm="data-stack", resource_metadata="http://127.0.0.1:8899/.well-known/oauth-protected-resource", error="invalid_token", ...
```

`GET /.well-known/oauth-protected-resource`（RFC 9728）返回 `resource`、`authorization_servers`、`scopes_supported`，MCP 客户端可据此自动发现 IdP。

## 验证

```bash
export CARGO_HOME=$PWD/.cargo-home TMPDIR=$PWD/.tmp
cargo test --workspace      # 77 个测试
```

测试分布：

| crate | 数量 | 覆盖 |
|---|---|---|
| ds-core | 15 | 类型/策略/鉴权词汇 |
| ds-store | 9 | CRUD、upsert、迁移、会话/登录态单次使用 |
| ds-auth | 35 | 单元 19（PKCE 向量、预设端点、缓存）+ 集成 16（本地 JWKS 服务器：过期/错 iss/错 aud/alg=none/HS256 混淆/未知 kid/Keycloak realm 角色/PKCE 全流程） |
| ds-service | 6 | 治理全链路、语义指标、工作区隔离、SQLite 真库、新引擎驱动存在 |
| ds-server | 9 | 401 质询、作用域 403、工作区绑定、MCP 需 mcp 作用域、/auth/me |

端到端验证（已实际跑过）：

```bash
DS_AUTH_ENABLED=true DS_AUTH_PRESET=keycloak DS_ISSUER=https://kc.example.com/realms/demo \
  DS_CLIENT_ID=data-stack ds serve --db authdemo.db --addr 127.0.0.1:8901

curl -s -o /dev/null -w "%{http_code}\n" localhost:8901/api/health      # 200 公开
curl -s -D - localhost:8901/api/workspaces | grep -i www-authenticate    # 401 + 质询
curl -s localhost:8901/.well-known/oauth-protected-resource             # RFC 9728
curl -s -o /dev/null -D - "localhost:8901/auth/login?return_to=/ui"     # 303 到 IdP
```

## 已知边界

- `snowflake` / `bigquery` / `http_sql` 只有元数据占位，执行返回 `UNSUPPORTED`；`sync_instance` 会把失败按库汇报而不是整体报错。
- `doris` / `starrocks` 的 `information_schema.KEY_COLUMN_USAGE` 不提供主键，已降级为空而不中断同步。
- `clickhouse` 走 HTTP 接口；`tls=true` 走 https（`options.tls`）。
- SQL 策略是关键字/语句级判定，不是完整解析器；`demo` 引擎只支持 `SELECT ... FROM <table>` 及聚合。
- 鉴权关闭时所有请求为匿名 admin；关闭状态的 `caller` 由调用方自报，仅用于审计。
- 会话存于服务端 SQLite，未做分布式共享（多实例部署需外部会话存储）。
