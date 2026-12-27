//! End-to-end test: workspace -> instance -> sync -> classify -> query -> mask.

use ds_core::{DsError, EngineType, MaskStrategy, SemanticType, SensitivityLevel, StatementKind, TableType};
use ds_service::access::{GrantSpec, QueryRequest};
use ds_service::classify::ClassificationSpec;
use ds_service::instance::InstanceSpec;
use ds_service::semantic::{FieldSpec, MetricSpec, ModelSpec};
use ds_service::DataStack;

fn spec(name: &str, engine: EngineType) -> InstanceSpec {
    InstanceSpec {
        name: name.into(),
        title: name.into(),
        engine,
        database: "demo".into(),
        read_only: true,
        options: serde_json::json!({}),
        ..Default::default()
    }
}

fn demo_stack() -> (DataStack, String) {
    let stack = DataStack::in_memory().unwrap();
    let ws = stack.create_workspace("default", Some("默认工作区"), None).unwrap();
    stack.create_instance(&ws.id, &spec("demo", EngineType::Demo)).unwrap();
    (stack, ws.id)
}

#[test]
fn full_governance_flow() {
    let (stack, ws) = demo_stack();

    // --- discover + sync ------------------------------------------------
    let reports = stack.sync_instance(&ws, "demo").unwrap();
    assert_eq!(reports.len(), 1);
    let report = &reports[0];
    assert_eq!(report.database_name, "demo");
    assert_eq!(report.status, ds_core::SyncStatus::Ok, "{report:?}");
    assert_eq!(report.table_count, 2);
    assert_eq!(report.column_count, 10);

    let dbs = stack.list_databases(&ws, None).unwrap();
    assert_eq!(dbs.len(), 1);
    let db = &dbs[0];

    let tables = stack.list_tables(&ws, &db.id).unwrap();
    assert_eq!(tables.len(), 2);
    let users = tables.iter().find(|t| t.name == "users").unwrap();
    assert_eq!(users.table_type, TableType::Table);

    let detail = stack.describe_table(&ws, &users.id).unwrap();
    assert_eq!(detail.columns.len(), 5);
    let id_col = detail.columns.iter().find(|c| c.name == "id").unwrap();
    assert!(id_col.is_primary_key);
    assert!(!id_col.nullable);

    // --- classification -------------------------------------------------
    stack
        .create_classification(
            &ws,
            &ClassificationSpec {
                name: "手机号".into(),
                level: SensitivityLevel::L4,
                description: "手机号码".into(),
                column_pattern: "^(phone|mobile|tel)$".into(),
                comment_pattern: None,
                mask_strategy: MaskStrategy::Last4,
                priority: 10,
                enabled: true,
            },
        )
        .unwrap();
    stack
        .create_classification(
            &ws,
            &ClassificationSpec {
                name: "邮箱".into(),
                level: SensitivityLevel::L3,
                description: "电子邮件".into(),
                column_pattern: "(?i)email".into(),
                comment_pattern: None,
                mask_strategy: MaskStrategy::Email,
                priority: 5,
                enabled: true,
            },
        )
        .unwrap();

    let cls = stack.classify_database(&ws, &db.id).unwrap();
    assert_eq!(cls.scanned_columns, 10);
    assert_eq!(cls.matched_columns, 2, "hits: {:?}", cls.hits);
    assert!(cls.hits.iter().any(|h| h.column == "phone" && h.level == SensitivityLevel::L4));
    assert!(cls.hits.iter().any(|h| h.column == "email" && h.level == SensitivityLevel::L3));

    let detail = stack.describe_table(&ws, &users.id).unwrap();
    let phone = detail.columns.iter().find(|c| c.name == "phone").unwrap();
    assert_eq!(phone.sensitivity, SensitivityLevel::L4);
    assert_eq!(phone.mask_strategy, Some(MaskStrategy::Last4));
    assert!(phone.classification_id.is_some());

    // --- query as anonymous (no grant => L1 clearance) -------------------
    let resp = stack
        .query(&QueryRequest::new(&ws, &db.id, "SELECT * FROM users"))
        .unwrap();
    assert_eq!(resp.row_count, 3);
    assert_eq!(resp.statement_kind, StatementKind::Read);
    assert!(resp.masked_columns.contains(&"phone".to_string()));
    assert!(resp.masked_columns.contains(&"email".to_string()));
    // phone 13800138000 -> *******8000
    let phone_idx = resp.columns.iter().position(|c| c == "phone").unwrap();
    assert_eq!(resp.rows[0][phone_idx], serde_json::json!("*******8000"));
    // name column stays readable
    let name_idx = resp.columns.iter().position(|c| c == "name").unwrap();
    assert_eq!(resp.rows[0][name_idx], serde_json::json!("张三"));

    // --- grant L4 clearance to analyst ----------------------------------
    stack
        .upsert_grant(
            &ws,
            &GrantSpec {
                principal: "analyst".into(),
                database_id: db.id.clone(),
                max_level: SensitivityLevel::L4,
                allow_write: false,
                expires_at: None,
            },
        )
        .unwrap();

    let resp = stack
        .query(&QueryRequest::new(&ws, &db.id, "SELECT phone FROM users").with_caller("analyst"))
        .unwrap();
    assert!(resp.masked_columns.is_empty(), "{:?}", resp.masked_columns);
    assert_eq!(resp.rows[0][0], serde_json::json!("13800138000"));

    // --- write guard ----------------------------------------------------
    let denied = stack.query(
        &QueryRequest::new(&ws, &db.id, "DELETE FROM users").with_caller("analyst"),
    );
    assert!(matches!(denied, Err(DsError::Denied(_))), "{denied:?}");

    // --- dangerous statement --------------------------------------------
    let ddl = stack.query(&QueryRequest::new(&ws, &db.id, "DROP TABLE users").with_caller("analyst"));
    assert!(matches!(ddl, Err(DsError::Denied(_))));

    // --- strict workspace: L4 becomes a denial ---------------------------
    stack.update_workspace(&ws, None, None, Some(true)).unwrap();
    // orders has no classified column, so a query on it still succeeds.
    let strict = stack.query(
        &QueryRequest::new(&ws, &db.id, "SELECT amount FROM orders").with_caller("nobody"),
    );
    assert!(strict.is_ok(), "{strict:?}");
    // users.phone is L4 and the caller has L1 clearance -> hard denial.
    let strict =
        stack.query(&QueryRequest::new(&ws, &db.id, "SELECT phone FROM users").with_caller("nobody"));
    assert!(matches!(strict, Err(DsError::Denied(_))), "{strict:?}");
    // A cleared caller is unaffected.
    let cleared = stack.query(
        &QueryRequest::new(&ws, &db.id, "SELECT phone FROM users").with_caller("analyst"),
    );
    assert!(cleared.is_ok(), "{cleared:?}");
    stack.update_workspace(&ws, None, None, Some(false)).unwrap();

    // --- audit log ------------------------------------------------------
    let logs = stack.query_logs(&ws, 50).unwrap();
    assert!(logs.iter().any(|l| l.status == ds_core::QueryStatus::Success));
    assert!(logs.iter().any(|l| l.status == ds_core::QueryStatus::Denied));
    assert!(logs.iter().all(|l| l.workspace_id == ws));
}

#[test]
fn semantic_model_and_metric() {
    let (stack, ws) = demo_stack();
    stack.sync_instance(&ws, "demo").unwrap();
    let db = stack.list_databases(&ws, None).unwrap().remove(0);
    let tables = stack.list_tables(&ws, &db.id).unwrap();
    let orders = tables.iter().find(|t| t.name == "orders").unwrap();

    let model = stack
        .create_semantic_model(
            &ws,
            &ModelSpec {
                table: orders.id.clone(),
                name: "订单".into(),
                description: "订单明细模型".into(),
            },
        )
        .unwrap();

    stack
        .upsert_semantic_field(
            &ws,
            &model.id,
            &FieldSpec {
                column: "amount".into(),
                name: "订单金额".into(),
                semantic_type: SemanticType::Measure,
                expression: None,
                unit: Some("元".into()),
                description: String::new(),
                ordinal: 1,
            },
        )
        .unwrap();

    // Semantic type is mirrored onto the physical column for discovery.
    let cols = stack.list_columns(&ws, &orders.id).unwrap();
    let amount = cols.iter().find(|c| c.name == "amount").unwrap();
    assert_eq!(amount.semantic_type, Some(SemanticType::Measure));

    stack
        .upsert_metric(
            &ws,
            &model.id,
            &MetricSpec {
                name: "gmv".into(),
                display_name: "GMV".into(),
                expression: "amount".into(),
                aggregation: "sum".into(),
                description: "成交总额".into(),
                synonyms: vec!["成交额".into(), "销售额".into()],
            },
        )
        .unwrap();

    let detail = stack.get_semantic_model(&ws, &model.id).unwrap();
    assert_eq!(detail.fields.len(), 1);
    assert_eq!(detail.metrics.len(), 1);
    assert_eq!(detail.metrics[0].synonyms.len(), 2);

    let result = stack.query_metric(&ws, "gmv", "analyst", 10).unwrap();
    assert!(result.sql.to_uppercase().contains("SUM(AMOUNT)"));
    assert_eq!(result.columns, vec!["gmv".to_string()]);
    assert_eq!(result.rows.len(), 1);

    // Bad aggregation is rejected.
    let bad = stack.upsert_metric(
        &ws,
        &model.id,
        &MetricSpec {
            name: "bad".into(),
            display_name: String::new(),
            expression: "amount".into(),
            aggregation: "median".into(),
            description: String::new(),
            synonyms: vec![],
        },
    );
    assert!(matches!(bad, Err(DsError::Invalid(_))));
}

#[test]
fn workspace_isolation() {
    let stack = DataStack::in_memory().unwrap();
    let a = stack.create_workspace("team-a", None, None).unwrap();
    let b = stack.create_workspace("team-b", None, None).unwrap();

    stack.create_instance(&a.id, &spec("demo-a", EngineType::Demo)).unwrap();
    stack.create_instance(&b.id, &spec("demo-b", EngineType::Demo)).unwrap();
    stack.sync_instance(&a.id, "demo-a").unwrap();
    stack.sync_instance(&b.id, "demo-b").unwrap();

    // Each workspace only sees its own instances and databases.
    assert_eq!(stack.list_instances(&a.id).unwrap().len(), 1);
    assert_eq!(stack.list_instances(&b.id).unwrap()[0].name, "demo-b");
    assert_eq!(stack.list_databases(&a.id, None).unwrap().len(), 1);

    // A database from team-a is invisible to team-b.
    let db_a = stack.list_databases(&a.id, None).unwrap().remove(0);
    let cross = stack.get_database(&b.id, &db_a.id);
    assert!(matches!(cross, Err(DsError::NotFound(_))), "{cross:?}");

    // Duplicate workspace names are rejected.
    let dup = stack.create_workspace("team-a", None, None);
    assert!(matches!(dup, Err(DsError::Conflict(_))));

    let summary = stack.workspace_summary(&a.id).unwrap();
    assert_eq!(summary.instance_count, 1);
    assert_eq!(summary.database_count, 1);
}

#[test]
fn sqlite_instance_live_query() {
    // Build a real SQLite file, register it, sync, classify and query it.
    let dir = std::env::temp_dir().join(format!("ds_test_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("shop.db");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT NOT NULL, mobile TEXT, email TEXT);
             INSERT INTO customers (name, mobile, email) VALUES
                ('张三', '13800138000', 'zhangsan@example.com'),
                ('李四', '13900139000', 'lisi@example.com');
             CREATE VIEW v_customers AS SELECT id, name FROM customers;",
        )
        .unwrap();
    }

    let stack = DataStack::in_memory().unwrap();
    let ws = stack.create_workspace("local", None, None).unwrap();
    let instance = stack
        .create_instance(
            &ws.id,
            &InstanceSpec {
                name: "local-sqlite".into(),
                engine: EngineType::Sqlite,
                database: path.to_string_lossy().to_string(),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(instance.engine, EngineType::Sqlite);

    stack.ping_instance(&ws.id, "local-sqlite").unwrap();

    let reports = stack.sync_instance(&ws.id, "local-sqlite").unwrap();
    assert_eq!(reports[0].status, ds_core::SyncStatus::Ok, "{:?}", reports[0]);
    assert_eq!(reports[0].table_count, 2); // table + view

    let db = stack.list_databases(&ws.id, None).unwrap().remove(0);
    let tables = stack.list_tables(&ws.id, &db.id).unwrap();
    assert_eq!(tables.len(), 2);
    assert!(tables.iter().any(|t| t.name == "v_customers" && t.table_type == TableType::View));

    // Row estimate is captured by the sync.
    let customers = tables.iter().find(|t| t.name == "customers").unwrap();
    assert_eq!(customers.row_count_estimate, 2);

    // Auto-classification runs as part of sync when rules already exist.
    stack
        .create_classification(
            &ws.id,
            &ClassificationSpec {
                name: "手机号".into(),
                level: SensitivityLevel::L4,
                description: String::new(),
                column_pattern: "(?i)mobile".into(),
                comment_pattern: None,
                mask_strategy: MaskStrategy::Last4,
                priority: 1,
                enabled: true,
            },
        )
        .unwrap();
    let report = stack.sync_database(&ws.id, &db.id).unwrap();
    assert_eq!(report.status, ds_core::SyncStatus::Ok);

    let detail = stack.describe_table(&ws.id, "customers").unwrap();
    let mobile = detail.columns.iter().find(|c| c.name == "mobile").unwrap();
    assert_eq!(mobile.sensitivity, SensitivityLevel::L4);

    // Anonymous query: mobile masked, name visible.
    let resp = stack
        .query(&QueryRequest::new(&ws.id, &db.id, "SELECT id, name, mobile FROM customers ORDER BY id"))
        .unwrap();
    assert_eq!(resp.row_count, 2);
    assert_eq!(resp.masked_columns, vec!["mobile".to_string()]);
    assert_eq!(resp.rows[0][1], serde_json::json!("张三"));
    assert_eq!(resp.rows[0][2], serde_json::json!("*******8000"));

    // LIMIT injection keeps a runaway SELECT bounded.
    let limited = stack
        .query(
            &QueryRequest::new(&ws.id, &db.id, "SELECT * FROM customers")
                .with_max_rows(1),
        )
        .unwrap();
    assert_eq!(limited.row_count, 1);
    assert!(limited.truncated);

    // Write is denied for an anonymous caller on a read-only instance.
    let denied = stack.query(&QueryRequest::new(
        &ws.id,
        &db.id,
        "INSERT INTO customers (name) VALUES ('x')",
    ));
    assert!(matches!(denied, Err(DsError::Denied(_))), "{denied:?}");

    // With write permission the instance read-only flag still blocks it.
    stack
        .upsert_grant(
            &ws.id,
            &GrantSpec {
                principal: "writer".into(),
                database_id: db.id.clone(),
                max_level: SensitivityLevel::L5,
                allow_write: true,
                expires_at: None,
            },
        )
        .unwrap();
    let still_denied = stack.query(
        &QueryRequest::new(&ws.id, &db.id, "INSERT INTO customers (name) VALUES ('x')")
            .with_caller("writer"),
    );
    assert!(matches!(still_denied, Err(DsError::Denied(_))), "{still_denied:?}");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn metadata_only_engine_reports_unsupported() {
    let stack = DataStack::in_memory().unwrap();
    let ws = stack.create_workspace("cloud", None, None).unwrap();
    // Snowflake has no driver in this build, so it stays metadata-only.
    stack
        .create_instance(
            &ws.id,
            &InstanceSpec {
                name: "sf".into(),
                engine: EngineType::Snowflake,
                host: "acme.snowflakecomputing.com".into(),
                ..Default::default()
            },
        )
        .unwrap();

    let ping = stack.ping_instance(&ws.id, "sf");
    assert!(matches!(ping, Err(DsError::Unsupported(_))), "{ping:?}");

    let report = stack.sync_instance(&ws.id, "sf").unwrap();
    assert_eq!(report.len(), 1);
    assert_eq!(report[0].status, ds_core::SyncStatus::Failed);
    assert!(report[0].error.as_ref().unwrap().contains("no driver"));
}

/// The five newly wired engines are executable, so they must not be reported as
/// "no driver" — they fail with a connection error instead.
#[test]
fn new_engines_have_drivers_but_fail_to_connect() {
    let stack = DataStack::in_memory().unwrap();
    let ws = stack.create_workspace("wide", None, None).unwrap();

    for (name, engine) in [
        ("ch", EngineType::ClickHouse),
        ("doris", EngineType::Doris),
        ("sr", EngineType::StarRocks),
        ("ob", EngineType::OceanBase),
        ("tidb", EngineType::TiDB),
    ] {
        stack
            .create_instance(
                &ws.id,
                &InstanceSpec {
                    name: name.into(),
                    engine,
                    host: "127.0.0.1".into(),
                    // A port nothing listens on, so the attempt fails fast.
                    port: 1,
                    username: "u".into(),
                    password: "p".into(),
                    ..Default::default()
                },
            )
            .unwrap();

        let ping = stack.ping_instance(&ws.id, name);
        assert!(ping.is_err(), "{engine} should not be reachable on port 1");
        let message = ping.unwrap_err().to_string();
        assert!(
            !message.contains("no driver"),
            "{engine} should have a driver, got: {message}"
        );
    }

    // Engine metadata advertises them as executable with sensible default ports.
    assert_eq!(EngineType::ClickHouse.default_port(), Some(8123));
    assert_eq!(EngineType::Doris.default_port(), Some(9030));
    assert_eq!(EngineType::StarRocks.default_port(), Some(9030));
    assert_eq!(EngineType::OceanBase.default_port(), Some(2881));
    assert_eq!(EngineType::TiDB.default_port(), Some(4000));
    for e in [
        EngineType::ClickHouse,
        EngineType::Doris,
        EngineType::StarRocks,
        EngineType::OceanBase,
        EngineType::TiDB,
    ] {
        assert!(e.is_executable(), "{e} should be executable");
        assert!(e.multi_database(), "{e} supports multiple databases");
    }
    // The MySQL-protocol family shares one driver.
    for e in [
        EngineType::MySql,
        EngineType::TiDB,
        EngineType::OceanBase,
        EngineType::Doris,
        EngineType::StarRocks,
    ] {
        assert!(e.speaks_mysql(), "{e} speaks the MySQL protocol");
    }
}
