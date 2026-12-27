# 数据库设计：SQLite（开发）/ PostgreSQL（生产）

## 目标

- **开发/测试**：SQLite，零依赖、开箱即用，`Store::open_in_memory()` 即可跑单测。
- **生产**：PostgreSQL，schema/data/migration 三份 SQL 与 SQLite 一一对应。
- **可迁移**：`export-data` / `import-data` 用方言无关的 JSON 文档搬家。

## 目录结构

```
db/
  sqlite/
    schema.sql            -- 基线 DDL（15 张表 / 7 个索引）
    data.sql              -- 幂等种子数据（INSERT OR IGNORE）
  postgresql/
    schema.sql            -- 与 sqlite 逐表/逐列对应（ON CONFLICT DO NOTHING）
    data.sql
  migrations/
    sqlite/NNNN_slug.sql       -- 增量迁移（基线之后）
    postgresql/NNNN_slug.sql   -- 必须与 sqlite 同版本同 slug
```

编译期由 `crates/ds-store/build.rs` 收集 `db/migrations/**`，注入
`OUT_DIR/migrations.rs`，因此二进制运行时不依赖仓库目录结构。

## 版本化迁移

- 基线 `db/<dialect>/schema.sql` 记作版本 `0001`（名称 `baseline`）。
- 之后的增量迁移文件名为 `NNNN_slug.sql`，版本号必须为纯数字且不重复，
  否则 **构建失败**（`build.rs` 中 assert）。
- 已应用版本记录在 `schema_migrations(version, name, applied_at)` 表。
- 每个迁移在**独立事务**中执行：DDL 与版本记录要么一起成功，要么一起回滚。
- 迁移文件**不得**自带 `BEGIN`/`COMMIT`/`ROLLBACK`/`SAVEPOINT`——事务由运行器持有，
  `validate()` 会在执行前拒绝这种文件。
- 基线全部使用 `CREATE TABLE IF NOT EXISTS`，因此「版本化之前建好的库」下次打开时自愈。

## 方言差异与取舍

PostgreSQL schema 刻意保持与 SQLite 相同的类型编码，让 Rust 访问层可以共用：

| 语义 | SQLite | PostgreSQL | 说明 |
|------|--------|-----------|------|
| 时间戳 | `TEXT` | `TEXT` | RFC3339 UTC 字符串，如 `2024-01-01T00:00:00Z` |
| 布尔 | `INTEGER` 0/1 | `BIGINT` 0/1 | 避免跨后端的类型转换分叉 |
| 主键 | `TEXT` | `TEXT` | UUID / 固定种子 id（如 `ws_default`） |

升级到 `TIMESTAMPTZ` / `BOOLEAN` 属于后续动作，需要与 PostgreSQL 访问层同时落地。

## 命令

```bash
# 开发：SQLite
ds migrate --db data-stack.db            # 应用全部待执行迁移（幂等）
ds migrate --db data-stack.db --status   # 只打印状态（CI 断言用）
ds seed    --db data-stack.db            # 写入 data.sql 种子 + 演示数据

# 生产：PostgreSQL（PostgreSQL 版本与 SQLite 完全相同）
ds migrate --url postgres://user:pw@host:5432/dbname
ds seed    --url postgres://user:pw@host:5432/dbname

# 跨后端搬家（方言无关 JSON）
ds export-data out.json --db data-stack.db
ds import-data out.json --db new.db
```

`Store::open()` 本身就会执行迁移，所以 `ds migrate` 主要价值是把**迁移状态变成可断言**的：
`--status` 输出「共 N 个版本，0 个待执行」即可用于 CI 守卫。

## 数据搬运（transfer）

`crates/ds-store/src/transfer.rs` 定义方言无关文档：

```json
{"version": 1, "tables": {"workspaces": [{"id": "ws_default", ...}]}}
```

- 表按依赖顺序导出/入（`TABLE_ORDER`），父表先于子表，回填不触发外键冲突。
- `schema_migrations` 属于「描述目标」而非业务数据，导出时排除。
- SQLite 端用 `INSERT OR REPLACE`，PostgreSQL 端用
  `json_populate_record(NULL::table, $1::json)` + `ON CONFLICT DO NOTHING`，
  列类型由表定义决定，无需维护第二份类型映射表。
- `version` 不匹配直接报错，避免旧文档被静默误读。

## 测试覆盖

`crates/ds-store` 内联测试（`cargo test -p ds-store`）：

- `migrations::tests` — 迁移顺序、二次运行为 no-op、版本记录、
  事务语句拒绝、失败迁移不被记录、`Store::open` 触发迁移、双方言版本集合一致。
- `transfer::tests` — 导出含种子行且不含 `schema_migrations`、round-trip 一致、
  重复导入幂等、未知版本拒绝。

## 已知限制

- **PostgreSQL 无法在本机沙箱启动**：macOS seatbelt 只放行 `shmget(IPC_PRIVATE)`，
  而 PostgreSQL 用非零 SysV key，`initdb` 直接 EPERM。因此：
  PostgreSQL 侧目前只做**静态一致性校验**（表/索引/列与 SQLite 逐项比对）
  与编译期编译校验，端到端运行需在真实 PostgreSQL 环境执行
  `ds migrate --url ...` 后再验证。
- `migrate --url` 使用 `postgres::NoTls`，TLS 需由隧道或后续接入。
- PostgreSQL 写入路径（repository 层）尚未实现，目前只有迁移与种子走 PostgreSQL。
