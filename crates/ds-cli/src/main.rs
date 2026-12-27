//! `ds` — command line entry point for the data-stack platform.
//!
//! Subcommands:
//!   serve  启动 REST API + MCP(HTTP) 服务
//!   mcp    以 stdio 方式运行 MCP server
//!   seed   写入演示工作区/实例/分类规则/语义模型
//!   ws / inst / db / query / sync / classify / grants / logs  运维命令

use std::process::ExitCode;

use ds_core::{EngineType, MaskStrategy, SensitivityLevel};
use ds_auth::AuthService;
use ds_mcp::{serve_stdio, McpServer};
use ds_server::AppState;
use ds_service::classify::ClassificationSpec;
use ds_service::instance::InstanceSpec;
use ds_service::DataStack;
use serde_json::{json, Value};

const USAGE: &str = r#"ds — 数据平台 CLI

用法: ds <命令> [选项]

命令:
  serve    [--addr 127.0.0.1:8899] [--db data-stack.db] [--workspace <默认工作区>]
           启动 REST API 与 MCP(HTTP) 服务
  mcp      [--db data-stack.db] [--workspace <默认工作区>] [--caller <身份>]
           以 stdio 方式运行 MCP server（供 MCP 客户端接入）
  seed     [--db data-stack.db]
           写入演示数据（工作区、demo 实例、同步、分类规则、语义模型）
  migrate  [--db data-stack.db | --url postgres://user:pw@host:5432/db] [--status]
           执行数据库迁移（db/migrations/<dialect>/*.sql），--status 只打印状态
  seed     --url postgres://user:pw@host:5432/db
           把 data.sql 种子数据写入 PostgreSQL（幂等）
  export-data <out.json> [--db data-stack.db]
           把全部业务表导出为方言无关的 JSON 文档
  import-data <in.json>  [--db data-stack.db]
           把 JSON 文档导入当前数据库（幂等）
  ws list|create <name>|show <ws>|delete <ws>
  inst list <ws> | add <ws> --name n --engine sqlite|mysql|postgres|demo|... [--host h] [--port p]
                          [--user u] [--password p] [--database d] [--read-write]
        | rm <ws> <instance> | ping <ws> <instance>
  db   list <ws> [--instance i] | sync <ws> <instance|database>
  query <ws> <database> <sql> [--caller c] [--max-rows n]
  classify list <ws> | run <ws> [database]
  logs <ws> [--limit n]
  auth show | login [--return-to p] | whoami <token> | logout

全局选项:
  --db <path>   数据文件（默认 data-stack.db，可用环境变量 DS_DB 覆盖）

鉴权（OAuth 2.1，外部 IdP）:
  DS_AUTH_ENABLED=true      启用鉴权（默认关闭，关闭时所有请求为匿名 admin）
  DS_AUTH_PRESET=keycloak|entra|auth0|generic|mock
  DS_ISSUER=<issuer url>    与 token 的 iss 声明完全一致
  DS_CLIENT_ID / DS_CLIENT_SECRET / DS_AUDIENCE / DS_SCOPES
  DS_WORKSPACE_CLAIM / DS_ROLE_CLAIM / DS_PUBLIC_URL / DS_SESSION_TTL
"#;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("错误: {e}");
            ExitCode::from(1)
        }
    }
}

type CliResult = Result<(), Box<dyn std::error::Error>>;

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn db_path(args: &[String]) -> String {
    flag(args, "--db")
        .or_else(|| std::env::var("DS_DB").ok())
        .unwrap_or_else(|| "data-stack.db".to_string())
}

/// Positional arguments after the subcommand, skipping flags and their values.
fn positionals(args: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip_next = false;
    for a in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if value_flags.contains(&a.as_str()) {
            skip_next = true;
            continue;
        }
        if a.starts_with("--") {
            continue;
        }
        out.push(a.clone());
    }
    out
}

const VALUE_FLAGS: &[&str] = &[
    "--addr", "--db", "--workspace", "--caller", "--name", "--engine", "--host", "--port",
    "--user", "--password", "--database", "--instance", "--max-rows", "--limit", "--title",
    "--return-to", "--token", "--issuer", "--preset", "--client-id", "--audience", "--url",
];

fn run(args: &[String]) -> CliResult {
    let cmd = args[0].as_str();
    let rest = &args[1..];

    match cmd {
        "serve" => cmd_serve(rest),
        "mcp" => cmd_mcp(rest),
        "seed" => cmd_seed(rest),
        "migrate" => cmd_migrate(rest),
        "export-data" => cmd_export_data(rest),
        "import-data" => cmd_import_data(rest),
        "ws" => cmd_ws(rest),
        "inst" => cmd_inst(rest),
        "db" => cmd_db(rest),
        "query" => cmd_query(rest),
        "classify" => cmd_classify(rest),
        "logs" => cmd_logs(rest),
        "auth" => cmd_auth(rest),
        other => {
            eprintln!("未知命令: {other}\n");
            println!("{USAGE}");
            std::process::exit(2);
        }
    }
}

fn open_stack(args: &[String]) -> CliResult2<DataStack> {
    DataStack::open(db_path(args)).map_err(|e| Box::new(e) as Box<dyn std::error::Error>)
}

type CliResult2<T> = Result<T, Box<dyn std::error::Error>>;

fn cmd_serve(args: &[String]) -> CliResult {
    let addr = flag(args, "--addr").unwrap_or_else(|| "127.0.0.1:8899".to_string());
    let stack = open_stack(args)?;
    let default_ws = flag(args, "--workspace");
    let mut state = AppState::new(stack);
    if let Some(ws) = default_ws {
        state.mcp = std::sync::Arc::new(
            McpServer::new(state.stack.clone()).with_default_workspace(ws),
        );
    }

    // OAuth 2.1 resource-server configuration (external IdP).
    let auth_config = auth_config_from_env_and_flags(args);
    if auth_config.enabled {
        let service = AuthService::from_config(auth_config.clone(), state.stack.store.clone())?;
        println!(
            "鉴权已启用: preset={} issuer={} jwks={}",
            auth_config.preset,
            auth_config.issuer,
            service.endpoints().jwks_uri
        );
        state = state.with_auth(std::sync::Arc::new(service));
    } else {
        println!("鉴权未启用（DS_AUTH_ENABLED=false）：所有请求按匿名 admin 处理");
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let local = ds_server::serve(state, &addr).await?;
        println!("data-stack 服务已启动: http://{local}");
        println!("  REST : http://{local}/api/health");
        println!("  MCP  : POST http://{local}/mcp");
        if auth_config.enabled {
            println!("  登录 : {local}/auth/login");
            println!("  元数据: {local}/.well-known/oauth-protected-resource");
        }
        // Park forever; the server task keeps running.
        futures_pending().await;
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    Ok(())
}

/// Build the auth configuration from environment variables, then let explicit
/// CLI flags override them.
fn auth_config_from_env_and_flags(args: &[String]) -> ds_core::AuthConfig {
    let mut cfg = ds_auth::config_from_env();
    if let Some(v) = flag(args, "--issuer") {
        cfg.issuer = v;
        cfg.enabled = true;
    }
    if let Some(v) = flag(args, "--preset") {
        if let Ok(p) = v.parse::<ds_core::IdpPreset>() {
            cfg.preset = p;
        }
    }
    if let Some(v) = flag(args, "--client-id") {
        cfg.client_id = v;
    }
    if let Some(v) = flag(args, "--audience") {
        cfg.audience = v;
    }
    if has_flag(args, "--auth") {
        cfg.enabled = true;
    }
    cfg
}

fn cmd_auth(args: &[String]) -> CliResult {
    let pos = positionals(args, VALUE_FLAGS);
    let stack = open_stack(args)?;
    let mut cfg = auth_config_from_env_and_flags(args);
    if pos.first().map(|s| s.as_str()) == Some("show") {
        println!("{}", serde_json::to_string_pretty(&cfg)?);
        return Ok(());
    }

    if !cfg.enabled {
        return Err("鉴权未启用：请设置 DS_AUTH_ENABLED=true 或传 --auth".into());
    }
    cfg.enabled = true;
    let service = AuthService::from_config(cfg, stack.store.clone())?;

    match pos.first().map(|s| s.as_str()) {
        Some("show") | None => {
            println!("{}", serde_json::to_string_pretty(&service.describe())?);
        }
        Some("login") => {
            let return_to = flag(args, "--return-to").unwrap_or_else(|| "/".into());
            let (url, _state) = service.start_login(&return_to)?;
            println!("在浏览器中打开以下地址完成登录:\n{url}");
        }
        Some("whoami") => {
            let token = flag(args, "--token")
                .or_else(|| pos.get(1).cloned())
                .ok_or("缺少 token（--token <jwt>）")?;
            let principal = service.verifier().verify(&token)?;
            println!("{}", serde_json::to_string_pretty(&principal)?);
        }
        Some("logout") => {
            let session_id = flag(args, "--token").ok_or("缺少 session id（--token <id>）")?;
            service.revoke_session(&session_id)?;
            println!("会话已注销");
        }
        Some(other) => return Err(format!("未知子命令: {other}").into()),
    }
    Ok(())
}

/// Await forever (Ctrl-C terminates the process).
async fn futures_pending() {
    tokio::signal::ctrl_c().await.ok();
}

fn cmd_mcp(args: &[String]) -> CliResult {
    let stack = open_stack(args)?;
    let mut server = McpServer::new(stack);
    if let Some(ws) = flag(args, "--workspace") {
        server = server.with_default_workspace(ws);
    }
    if let Some(caller) = flag(args, "--caller") {
        server = server.with_default_caller(caller);
    }
    serve_stdio(&server)?;
    Ok(())
}

fn cmd_seed(args: &[String]) -> CliResult {
    // Production path: seed the reference rows into PostgreSQL by URL.
    if let Some(url) = flag(args, "--url") {
        ds_store::migrations::seed_postgres_url(&url)?;
        println!("已写入种子数据 (data.sql) -> {url}");
        return Ok(());
    }

    let stack = open_stack(args)?;
    // Reference rows from db/sqlite/data.sql: default workspace, demo instance,
    // classification presets, default access grant. Idempotent.
    stack.store.seed()?;

    // Workspace (idempotent: reuse if the name is taken).
    let ws = match stack.create_workspace("default", Some("默认工作区"), Some("演示用工作区")) {
        Ok(ws) => ws,
        Err(ds_core::DsError::Conflict(_)) => stack.get_workspace("default")?,
        Err(e) => return Err(e.into()),
    };
    println!("工作区: {} ({})", ws.name, ws.id);

    // Demo instance + sync.
    let existing = stack.list_instances(&ws.id)?;
    if !existing.iter().any(|i| i.name == "demo") {
        stack.create_instance(
            &ws.id,
            &InstanceSpec {
                name: "demo".into(),
                title: "演示数据源".into(),
                engine: EngineType::Demo,
                ..Default::default()
            },
        )?;
    }
    let reports = stack.sync_instance(&ws.id, "demo")?;
    for r in &reports {
        println!(
            "同步 {}: {:?} / {} 表 / {} 列",
            r.database_name, r.status, r.table_count, r.column_count
        );
    }

    // Classification rules.
    let rules = stack.list_classifications(&ws.id)?;
    if rules.is_empty() {
        for spec in [
            ClassificationSpec {
                name: "手机号".into(),
                level: SensitivityLevel::L4,
                description: "手机号码，保留后四位".into(),
                column_pattern: "(?i)^(phone|mobile|tel)$".into(),
                comment_pattern: None,
                mask_strategy: MaskStrategy::Last4,
                priority: 20,
                enabled: true,
            },
            ClassificationSpec {
                name: "邮箱".into(),
                level: SensitivityLevel::L3,
                description: "电子邮件地址".into(),
                column_pattern: "(?i)email".into(),
                comment_pattern: None,
                mask_strategy: MaskStrategy::Email,
                priority: 10,
                enabled: true,
            },
            ClassificationSpec {
                name: "金额".into(),
                level: SensitivityLevel::L2,
                description: "金额类字段".into(),
                column_pattern: "(?i)^(amount|price|salary|balance)$".into(),
                comment_pattern: None,
                mask_strategy: MaskStrategy::Null,
                priority: 5,
                enabled: true,
            },
        ] {
            stack.create_classification(&ws.id, &spec)?;
        }
    }

    let cls = stack.classify_workspace(&ws.id)?;
    for c in &cls {
        println!("分类: 扫描 {} 列，命中 {} 列", c.scanned_columns, c.matched_columns);
    }

    // Semantic model over orders.
    let db = stack.list_databases(&ws.id, None)?.remove(0);
    if stack.list_semantic_models(&ws.id)?.is_empty() {
        let tables = stack.list_tables(&ws.id, &db.id)?;
        if let Some(orders) = tables.iter().find(|t| t.name == "orders") {
            let model = stack.create_semantic_model(
                &ws.id,
                &ds_service::semantic::ModelSpec {
                    table: orders.id.clone(),
                    name: "订单".into(),
                    description: "订单事实表语义模型".into(),
                },
            )?;
            stack.upsert_semantic_field(
                &ws.id,
                &model.id,
                &ds_service::semantic::FieldSpec {
                    column: "amount".into(),
                    name: "订单金额".into(),
                    semantic_type: ds_core::SemanticType::Measure,
                    expression: None,
                    unit: Some("元".into()),
                    description: "订单金额".into(),
                    ordinal: 1,
                },
            )?;
            stack.upsert_semantic_field(
                &ws.id,
                &model.id,
                &ds_service::semantic::FieldSpec {
                    column: "status".into(),
                    name: "订单状态".into(),
                    semantic_type: ds_core::SemanticType::Dimension,
                    expression: None,
                    unit: None,
                    description: "订单状态".into(),
                    ordinal: 2,
                },
            )?;
            stack.upsert_metric(
                &ws.id,
                &model.id,
                &ds_service::semantic::MetricSpec {
                    name: "gmv".into(),
                    display_name: "GMV".into(),
                    expression: "amount".into(),
                    aggregation: "sum".into(),
                    description: "成交总额".into(),
                    synonyms: vec!["成交额".into(), "销售额".into()],
                },
            )?;
            println!("语义模型: 订单（指标 gmv）");
        }
    }

    println!("\n完成。启动服务: ds serve --db {}", db_path(args));
    Ok(())
}

/// `ds migrate [--db ...] [--status]`
///
/// `Store::open` already migrates, so this command exists to make the schema
/// state inspectable — CI and operators can assert "no pending migrations".
fn cmd_migrate(args: &[String]) -> CliResult {
    // Production path: `--url postgres://user:pw@host:5432/db` runs the very same
    // migration list against PostgreSQL instead of the local SQLite file.
    if let Some(url) = flag(args, "--url") {
        let report = ds_store::migrations::migrate_postgres_url(&url)?;
        print_report(&report, &url);
        return Ok(());
    }

    let stack = open_stack(args)?;
    let report = stack.store.migrate_report()?;
    print_report(&report, &db_path(args));
    Ok(())
}

fn print_report(report: &ds_store::migrations::MigrationReport, target: &str) {
    if report.applied.is_empty() {
        println!(
            "无待执行迁移（数据库已是最新，共 {} 个版本）",
            report.skipped.len()
        );
    } else {
        for version in &report.applied {
            println!("已应用 {version}");
        }
    }
    println!("目标: {target}");
}

/// `ds export-data <out.json> [--db ...]`
fn cmd_export_data(args: &[String]) -> CliResult {
    let stack = open_stack(args)?;
    let pos = positionals(args, VALUE_FLAGS);
    let out = pos.first().ok_or("缺少输出文件路径")?;

    let doc = stack.store.export_json()?;
    let text = serde_json::to_string_pretty(&doc)?;
    std::fs::write(out, text)?;

    let rows: usize = doc["tables"]
        .as_object()
        .map(|t| {
            t.values()
                .filter_map(|v| v.as_array())
                .map(|a| a.len())
                .sum()
        })
        .unwrap_or(0);
    println!("已导出 {rows} 行 -> {out}");
    Ok(())
}

/// `ds import-data <in.json> [--db ...]`
fn cmd_import_data(args: &[String]) -> CliResult {
    let stack = open_stack(args)?;
    let pos = positionals(args, VALUE_FLAGS);
    let input = pos.first().ok_or("缺少输入文件路径")?;

    let text = std::fs::read_to_string(input)?;
    let doc: Value = serde_json::from_str(&text)?;
    let rows = stack.store.import_json(&doc)?;
    println!("已导入 {rows} 行 <- {input}");
    Ok(())
}

fn cmd_ws(args: &[String]) -> CliResult {
    let stack = open_stack(args)?;
    let pos = positionals(args, VALUE_FLAGS);
    match pos.first().map(|s| s.as_str()) {
        Some("list") | None => {
            for ws in stack.list_workspaces()? {
                println!("{}\t{}\t{}", ws.id, ws.name, ws.title);
            }
        }
        Some("create") => {
            let name = pos.get(1).ok_or("缺少工作区名称")?;
            let ws = stack.create_workspace(name, flag(args, "--title").as_deref(), None)?;
            println!("已创建: {} ({})", ws.name, ws.id);
        }
        Some("show") => {
            let ws = pos.get(1).ok_or("缺少工作区")?;
            let summary = stack.workspace_summary(ws)?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Some("delete") => {
            let ws = pos.get(1).ok_or("缺少工作区")?;
            stack.delete_workspace(ws)?;
            println!("已删除");
        }
        Some(other) => return Err(format!("未知子命令: {other}").into()),
    }
    Ok(())
}

fn cmd_inst(args: &[String]) -> CliResult {
    let stack = open_stack(args)?;
    let pos = positionals(args, VALUE_FLAGS);
    match pos.first().map(|s| s.as_str()) {
        Some("list") => {
            let ws = pos.get(1).ok_or("缺少工作区")?;
            for i in stack.list_instances(ws)? {
                println!(
                    "{}\t{}\t{}\t{}:{}",
                    i.id, i.name, i.engine, i.host, i.port
                );
            }
        }
        Some("add") => {
            let ws = pos.get(1).ok_or("缺少工作区")?;
            let engine: EngineType = flag(args, "--engine")
                .unwrap_or_else(|| "sqlite".into())
                .parse()
                .map_err(|e| format!("--engine: {e}"))?;
            let spec = InstanceSpec {
                name: flag(args, "--name").ok_or("缺少 --name")?,
                title: flag(args, "--title").unwrap_or_default(),
                engine,
                host: flag(args, "--host").unwrap_or_default(),
                port: flag(args, "--port")
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(0),
                username: flag(args, "--user").unwrap_or_default(),
                password: flag(args, "--password").unwrap_or_default(),
                database: flag(args, "--database").unwrap_or_default(),
                options: json!({}),
                read_only: !has_flag(args, "--read-write"),
            };
            let inst = stack.create_instance(ws, &spec)?;
            println!("已创建实例: {} ({})", inst.name, inst.id);
        }
        Some("rm") => {
            let ws = pos.get(1).ok_or("缺少工作区")?;
            let name = pos.get(2).ok_or("缺少实例名")?;
            stack.delete_instance(ws, name)?;
            println!("已删除");
        }
        Some("ping") => {
            let ws = pos.get(1).ok_or("缺少工作区")?;
            let name = pos.get(2).ok_or("缺少实例名")?;
            stack.ping_instance(ws, name)?;
            println!("可达");
        }
        Some(other) => return Err(format!("未知子命令: {other}").into()),
        None => return Err("用法: ds inst list|add|rm|ping".into()),
    }
    Ok(())
}

fn cmd_db(args: &[String]) -> CliResult {
    let stack = open_stack(args)?;
    let pos = positionals(args, VALUE_FLAGS);
    match pos.first().map(|s| s.as_str()) {
        Some("list") => {
            let ws = pos.get(1).ok_or("缺少工作区")?;
            let instance = flag(args, "--instance");
            for db in stack.list_databases(ws, instance.as_deref())? {
                println!(
                    "{}\t{}\t{}\t{} 表",
                    db.id, db.name, db.sync_status.as_str(), db.table_count
                );
            }
        }
        Some("sync") => {
            let ws = pos.get(1).ok_or("缺少工作区")?;
            let target = pos.get(2).ok_or("缺少实例或数据库")?;
            match stack.sync_database(ws, target) {
                Ok(report) => println!("{}", serde_json::to_string_pretty(&report)?),
                Err(ds_core::DsError::NotFound(_)) => {
                    let reports = stack.sync_instance(ws, target)?;
                    println!("{}", serde_json::to_string_pretty(&reports)?);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Some(other) => return Err(format!("未知子命令: {other}").into()),
        None => return Err("用法: ds db list|sync".into()),
    }
    Ok(())
}

fn cmd_query(args: &[String]) -> CliResult {
    let stack = open_stack(args)?;
    let pos = positionals(args, VALUE_FLAGS);
    let ws = pos.first().ok_or("缺少工作区")?;
    let database = pos.get(1).ok_or("缺少数据库")?;
    let sql = pos.get(2).ok_or("缺少 SQL")?;
    let caller = flag(args, "--caller").unwrap_or_else(|| "cli".into());
    let max_rows = flag(args, "--max-rows")
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let req = ds_service::access::QueryRequest::new(ws, database, sql)
        .with_caller(&caller)
        .with_max_rows(max_rows);
    let response = stack.query(&req)?;
    println!("{}", serde_json::to_string_pretty(&Value::from(serde_json::to_value(&response)?))?);
    if !response.masked_columns.is_empty() {
        eprintln!("已脱敏列: {}", response.masked_columns.join(", "));
    }
    Ok(())
}

fn cmd_classify(args: &[String]) -> CliResult {
    let stack = open_stack(args)?;
    let pos = positionals(args, VALUE_FLAGS);
    match pos.first().map(|s| s.as_str()) {
        Some("list") => {
            let ws = pos.get(1).ok_or("缺少工作区")?;
            for c in stack.list_classifications(ws)? {
                println!(
                    "{}\t{}\t{}\t{}",
                    c.name,
                    c.level.as_str(),
                    c.mask_strategy.as_str(),
                    c.column_pattern
                );
            }
        }
        Some("run") => {
            let ws = pos.get(1).ok_or("缺少工作区")?;
            match pos.get(2) {
                Some(db) => println!("{}", serde_json::to_string_pretty(&stack.classify_database(ws, db)?)?),
                None => println!("{}", serde_json::to_string_pretty(&stack.classify_workspace(ws)?)?),
            }
        }
        _ => return Err("用法: ds classify list|run".into()),
    }
    Ok(())
}

fn cmd_logs(args: &[String]) -> CliResult {
    let stack = open_stack(args)?;
    let pos = positionals(args, VALUE_FLAGS);
    let ws = pos.first().ok_or("缺少工作区")?;
    let limit = flag(args, "--limit").and_then(|v| v.parse().ok()).unwrap_or(50);
    for log in stack.query_logs(ws, limit)? {
        println!(
            "{}\t{}\t{}\t{}\t{}ms\t{}",
            log.created_at,
            log.caller,
            log.status.as_str(),
            log.statement_kind.as_str(),
            log.duration_ms,
            log.statement.chars().take(60).collect::<String>()
        );
    }
    Ok(())
}
