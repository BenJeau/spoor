use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};

use crate::log_list::{Catalog, CatalogOperator, ListMeta, LogEndpoint, MergedLog, SourceLog};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressStatus {
    Active,
    Done,
    Error,
}

impl ProgressStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Done => "done",
            Self::Error => "error",
        }
    }

    fn parse(raw: &str) -> Result<Self> {
        match raw {
            "active" => Ok(Self::Active),
            "done" => Ok(Self::Done),
            "error" => Ok(Self::Error),
            other => bail!("unknown log_progress status: {other}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogProgress {
    pub log_id: String,
    pub kind: String,
    pub url: String,
    pub next_index: u64,
    pub tree_size: u64,
    pub final_tree_size: Option<u64>,
    pub status: ProgressStatus,
    pub last_error: Option<String>,
    pub updated_at: Timestamp,
}

struct ListMetaRow {
    source: String,
    version: String,
    log_list_timestamp: Option<String>,
    is_all_logs: Option<i64>,
    asset_version: Option<i64>,
    asset_version_v2: Option<i64>,
}

impl TryFrom<ListMetaRow> for (String, ListMeta) {
    type Error = anyhow::Error;

    fn try_from(row: ListMetaRow) -> Result<Self> {
        let meta = ListMeta {
            version: row.version,
            log_list_timestamp: row.log_list_timestamp.map(|s| s.parse()).transpose()?,
            is_all_logs: row.is_all_logs.map(|v| v != 0),
            asset_version: row.asset_version.map(u64::try_from).transpose()?,
            asset_version_v2: row.asset_version_v2.map(u64::try_from).transpose()?,
        };
        Ok((row.source, meta))
    }
}

struct OperatorRow {
    id: i64,
    chrome_name: Option<String>,
    apple_name: Option<String>,
    emails_json: String,
}

impl TryFrom<OperatorRow> for (i64, CatalogOperator) {
    type Error = anyhow::Error;

    fn try_from(row: OperatorRow) -> Result<Self> {
        let operator = CatalogOperator {
            chrome_name: row.chrome_name,
            apple_name: row.apple_name,
            email: serde_json::from_str(&row.emails_json)?,
            logs: Vec::new(),
        };
        Ok((row.id, operator))
    }
}

struct LogRow {
    log_id: String,
    operator_id: i64,
    key: String,
    kind: String,
    url: String,
    submission_url: Option<String>,
    chrome_json: Option<String>,
    apple_json: Option<String>,
}

impl TryFrom<LogRow> for (i64, MergedLog) {
    type Error = anyhow::Error;

    fn try_from(row: LogRow) -> Result<Self> {
        let endpoint = match row.kind.as_str() {
            "rfc6962" => LogEndpoint::Rfc6962 { url: row.url },
            "tiled" => LogEndpoint::Tiled {
                submission_url: row.submission_url.unwrap_or_default(),
                monitoring_url: row.url,
            },
            other => bail!("unknown log kind in sqlite: {other}"),
        };
        let chrome: Option<SourceLog> = row
            .chrome_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;
        let apple: Option<SourceLog> = row
            .apple_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;

        Ok((
            row.operator_id,
            MergedLog {
                log_id: row.log_id,
                key: row.key,
                endpoint,
                chrome,
                apple,
            },
        ))
    }
}

struct ProgressRow {
    log_id: String,
    kind: String,
    url: String,
    next_index: i64,
    tree_size: i64,
    final_tree_size: Option<i64>,
    status: String,
    last_error: Option<String>,
    updated_at: String,
}

impl TryFrom<ProgressRow> for LogProgress {
    type Error = anyhow::Error;

    fn try_from(row: ProgressRow) -> Result<Self> {
        Ok(Self {
            log_id: row.log_id,
            kind: row.kind,
            url: row.url,
            next_index: u64::try_from(row.next_index).context("negative next_index")?,
            tree_size: u64::try_from(row.tree_size).context("negative tree_size")?,
            final_tree_size: row
                .final_tree_size
                .map(u64::try_from)
                .transpose()
                .context("negative final_tree_size")?,
            status: ProgressStatus::parse(&row.status)?,
            last_error: row.last_error,
            updated_at: row.updated_at.parse().context("invalid updated_at")?,
        })
    }
}

#[derive(Clone)]
pub struct Store {
    pool: SqlitePool,
}

impl Store {
    /// Opens a SQLite store (creating the file if needed), enables WAL + foreign keys,
    /// and runs embedded `sqlx` migrations.
    pub async fn open(database_url: &str) -> Result<Self> {
        let options = SqliteConnectOptions::from_str(database_url)
            .with_context(|| format!("invalid sqlite url: {database_url}"))?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5));

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await
            .with_context(|| format!("connecting to sqlite store: {database_url}"))?;

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .context("running store migrations")?;

        Ok(Self { pool })
    }

    /// Persists a merged CT `Catalog` (`list_meta`, `operators`, `logs`), cleans up
    /// orphaned operators, and initializes `log_progress` rows for new logs without
    /// resetting existing cursors.
    pub async fn save_catalog(&self, catalog: &Catalog) -> Result<usize> {
        let now = Timestamp::now().to_string();
        let mut tx = self.pool.begin().await?;

        upsert_list_meta(&mut tx, "chrome", &catalog.chrome, &now).await?;
        upsert_list_meta(&mut tx, "apple", &catalog.apple, &now).await?;

        let mut log_count = 0usize;
        for operator in &catalog.operators {
            let op_name = operator.name();
            let emails_json = serde_json::to_string(&operator.email)?;
            let operator_id = sqlx::query_scalar!(
                r#"
                INSERT INTO operators (name, chrome_name, apple_name, emails_json)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(name) DO UPDATE SET
                    chrome_name = excluded.chrome_name,
                    apple_name = excluded.apple_name,
                    emails_json = excluded.emails_json
                RETURNING id
                "#,
                op_name,
                operator.chrome_name,
                operator.apple_name,
                emails_json,
            )
            .fetch_one(&mut *tx)
            .await
            .with_context(|| format!("upserting operator {op_name}"))?;

            for log in &operator.logs {
                let kind = log.endpoint.kind();
                let (url, submission_url) = match &log.endpoint {
                    LogEndpoint::Rfc6962 { url } => (url.as_str(), None),
                    LogEndpoint::Tiled {
                        submission_url,
                        monitoring_url,
                    } => (monitoring_url.as_str(), Some(submission_url.as_str())),
                };
                let description = log.description();
                let chrome_state = log
                    .chrome
                    .as_ref()
                    .and_then(|s| s.state.as_ref())
                    .map(|st| st.kind());
                let apple_state = log
                    .apple
                    .as_ref()
                    .and_then(|s| s.state.as_ref())
                    .map(|st| st.kind());
                let temporal = log
                    .chrome
                    .as_ref()
                    .and_then(|s| s.temporal_interval.as_ref())
                    .or_else(|| {
                        log.apple
                            .as_ref()
                            .and_then(|s| s.temporal_interval.as_ref())
                    });
                let temporal_start = temporal.map(|t| t.start_inclusive.to_string());
                let temporal_end = temporal.map(|t| t.end_exclusive.to_string());
                let final_tree_size = final_tree_size_for(log)
                    .map(i64::try_from)
                    .transpose()
                    .context("final_tree_size overflow")?;
                let chrome_json = log.chrome.as_ref().map(serde_json::to_string).transpose()?;
                let apple_json = log.apple.as_ref().map(serde_json::to_string).transpose()?;

                sqlx::query!(
                    r#"
                    INSERT INTO logs (
                        log_id, operator_id, key, kind, url, submission_url, description,
                        chrome_state, apple_state, temporal_start, temporal_end,
                        final_tree_size, chrome_json, apple_json, updated_at
                    )
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                    ON CONFLICT(log_id) DO UPDATE SET
                        operator_id = excluded.operator_id,
                        key = excluded.key,
                        kind = excluded.kind,
                        url = excluded.url,
                        submission_url = excluded.submission_url,
                        description = excluded.description,
                        chrome_state = excluded.chrome_state,
                        apple_state = excluded.apple_state,
                        temporal_start = excluded.temporal_start,
                        temporal_end = excluded.temporal_end,
                        final_tree_size = COALESCE(excluded.final_tree_size, logs.final_tree_size),
                        chrome_json = excluded.chrome_json,
                        apple_json = excluded.apple_json,
                        updated_at = excluded.updated_at
                    "#,
                    log.log_id,
                    operator_id,
                    log.key,
                    kind,
                    url,
                    submission_url,
                    description,
                    chrome_state,
                    apple_state,
                    temporal_start,
                    temporal_end,
                    final_tree_size,
                    chrome_json,
                    apple_json,
                    now,
                )
                .execute(&mut *tx)
                .await
                .with_context(|| format!("upserting log {}", log.log_id))?;

                log_count += 1;
            }
        }

        // Initialize progress rows for any newly added logs without touching existing cursors.
        sqlx::query!(
            r#"
            INSERT OR IGNORE INTO log_progress (log_id, updated_at)
            SELECT log_id, ?1 FROM logs
            "#,
            now,
        )
        .execute(&mut *tx)
        .await
        .context("initializing log_progress rows")?;

        // Remove operators left with no logs (e.g. after an operator rename across syncs).
        sqlx::query!(
            r#"
            DELETE FROM operators
            WHERE NOT EXISTS (
                SELECT 1 FROM logs WHERE logs.operator_id = operators.id
            )
            "#
        )
        .execute(&mut *tx)
        .await
        .context("cleaning up orphaned operators")?;

        tx.commit().await?;
        Ok(log_count)
    }

    /// Reconstructs the persisted `Catalog` from SQLite without hitting the network.
    /// Returns `Ok(None)` if no catalog has been saved yet.
    pub async fn load_catalog(&self) -> Result<Option<Catalog>> {
        let meta_rows = sqlx::query_as!(
            ListMetaRow,
            r#"
            SELECT source, version, log_list_timestamp, is_all_logs, asset_version, asset_version_v2
            FROM list_meta
            "#
        )
        .fetch_all(&self.pool)
        .await?;

        if meta_rows.is_empty() {
            return Ok(None);
        }

        let mut chrome = None;
        let mut apple = None;
        for row in meta_rows {
            let (source, meta) = row.try_into()?;
            match source.as_str() {
                "chrome" => chrome = Some(meta),
                "apple" => apple = Some(meta),
                _ => {}
            }
        }

        // Both sources are currently required by `Catalog`; in the future we may support
        // loading single-source catalogs as well.
        let (Some(chrome), Some(apple)) = (chrome, apple) else {
            return Ok(None);
        };

        let op_rows = sqlx::query_as!(
            OperatorRow,
            r#"
            SELECT id, chrome_name, apple_name, emails_json
            FROM operators
            ORDER BY id
            "#
        )
        .fetch_all(&self.pool)
        .await?;

        let mut operators: BTreeMap<i64, CatalogOperator> = op_rows
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<_>>()?;

        let log_rows = sqlx::query_as!(
            LogRow,
            r#"
            SELECT log_id, operator_id, key, kind, url, submission_url, chrome_json, apple_json
            FROM logs
            ORDER BY rowid
            "#
        )
        .fetch_all(&self.pool)
        .await?;

        for row in log_rows {
            let (operator_id, log) = row.try_into()?;
            if let Some(op) = operators.get_mut(&operator_id) {
                op.logs.push(log);
            }
        }

        Ok(Some(Catalog {
            chrome,
            apple,
            operators: operators.into_values().collect(),
        }))
    }

    pub async fn get_progress(&self, log_id: &str) -> Result<Option<LogProgress>> {
        let row = sqlx::query_as!(
            ProgressRow,
            r#"
            SELECT p.log_id, l.kind, l.url, p.next_index, p.tree_size, l.final_tree_size,
                   p.status, p.last_error, p.updated_at
            FROM log_progress p
            JOIN logs l ON l.log_id = p.log_id
            WHERE p.log_id = ?1
            "#,
            log_id,
        )
        .fetch_optional(&self.pool)
        .await?;

        row.map(LogProgress::try_from).transpose()
    }

    pub async fn list_progress(&self) -> Result<Vec<LogProgress>> {
        let rows = sqlx::query_as!(
            ProgressRow,
            r#"
            SELECT p.log_id, l.kind, l.url, p.next_index, p.tree_size, l.final_tree_size,
                   p.status, p.last_error, p.updated_at
            FROM log_progress p
            JOIN logs l ON l.log_id = p.log_id
            ORDER BY p.log_id
            "#
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(LogProgress::try_from).collect()
    }

    /// Updates the last observed `tree_size` (monotonically) without advancing `next_index`.
    pub async fn update_tree_size(&self, log_id: &str, tree_size: u64) -> Result<()> {
        let now = Timestamp::now().to_string();
        let tree_size = i64::try_from(tree_size).context("tree_size overflow")?;

        let res = sqlx::query!(
            r#"
            UPDATE log_progress
            SET tree_size = MAX(tree_size, ?2),
                last_error = NULL,
                status = CASE WHEN status = 'error' THEN 'active' ELSE status END,
                updated_at = ?3
            WHERE log_id = ?1
            "#,
            log_id,
            tree_size,
            now,
        )
        .execute(&self.pool)
        .await?;

        if res.rows_affected() == 0 {
            bail!("log_progress row not found for log_id: {log_id}");
        }

        Ok(())
    }

    /// Advances `next_index` and `tree_size` after a batch is durably processed.
    /// Automatically marks the log `done` once `next_index >= logs.final_tree_size`.
    pub async fn advance_index(&self, log_id: &str, next_index: u64, tree_size: u64) -> Result<()> {
        let now = Timestamp::now().to_string();
        let next_index = i64::try_from(next_index).context("next_index overflow")?;
        let tree_size = i64::try_from(tree_size).context("tree_size overflow")?;

        let res = sqlx::query!(
            r#"
            UPDATE log_progress
            SET next_index = MAX(log_progress.next_index, ?2),
                tree_size = MAX(log_progress.tree_size, ?3),
                last_error = NULL,
                status = CASE
                    WHEN logs.final_tree_size IS NOT NULL
                         AND MAX(log_progress.next_index, ?2) >= logs.final_tree_size
                    THEN 'done'
                    ELSE 'active'
                END,
                updated_at = ?4
            FROM logs
            WHERE log_progress.log_id = ?1
              AND logs.log_id = log_progress.log_id
            "#,
            log_id,
            next_index,
            tree_size,
            now,
        )
        .execute(&self.pool)
        .await?;

        if res.rows_affected() == 0 {
            bail!("log_progress row not found for log_id: {log_id}");
        }

        Ok(())
    }

    /// Records the latest ingestion error without losing `next_index` or `tree_size`.
    pub async fn record_error(&self, log_id: &str, error: &str) -> Result<()> {
        let now = Timestamp::now().to_string();

        let res = sqlx::query!(
            r#"
            UPDATE log_progress
            SET status = 'error',
                last_error = ?2,
                updated_at = ?3
            WHERE log_id = ?1
            "#,
            log_id,
            error,
            now,
        )
        .execute(&self.pool)
        .await?;

        if res.rows_affected() == 0 {
            bail!("log_progress row not found for log_id: {log_id}");
        }

        Ok(())
    }
}

async fn upsert_list_meta(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    source: &str,
    meta: &ListMeta,
    now: &str,
) -> Result<()> {
    let ts = meta.log_list_timestamp.map(|t| t.to_string());
    let is_all_logs = meta.is_all_logs.map(i64::from);
    let asset_version = meta
        .asset_version
        .map(i64::try_from)
        .transpose()
        .context("asset_version overflow")?;
    let asset_version_v2 = meta
        .asset_version_v2
        .map(i64::try_from)
        .transpose()
        .context("asset_version_v2 overflow")?;

    sqlx::query!(
        r#"
        INSERT INTO list_meta (
            source, version, log_list_timestamp, is_all_logs, asset_version, asset_version_v2, synced_at
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT(source) DO UPDATE SET
            version = excluded.version,
            log_list_timestamp = excluded.log_list_timestamp,
            is_all_logs = excluded.is_all_logs,
            asset_version = excluded.asset_version,
            asset_version_v2 = excluded.asset_version_v2,
            synced_at = excluded.synced_at
        "#,
        source,
        meta.version,
        ts,
        is_all_logs,
        asset_version,
        asset_version_v2,
        now,
    )
    .execute(&mut **tx)
    .await?;

    Ok(())
}

fn final_tree_size_for(log: &MergedLog) -> Option<u64> {
    let chrome = log
        .chrome
        .as_ref()
        .and_then(|s| s.state.as_ref())
        .and_then(|st| st.final_tree_head_tree_size());
    let apple = log
        .apple
        .as_ref()
        .and_then(|s| s.state.as_ref())
        .and_then(|st| st.final_tree_head_tree_size());

    match (chrome, apple) {
        (Some(c), Some(a)) if c != a => {
            tracing::warn!(
                log_id = %log.log_id,
                chrome_final_tree_size = c,
                apple_final_tree_size = a,
                "Chrome and Apple disagree on final_tree_head.tree_size; using max"
            );
            Some(c.max(a))
        }
        (Some(c), Some(a)) => Some(c.max(a)),
        (Some(v), None) | (None, Some(v)) => Some(v),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_list::{FinalTreeHead, State};

    impl Store {
        async fn in_memory() -> Result<Self> {
            let options = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);

            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await
                .context("connecting to in-memory sqlite")?;

            sqlx::migrate!("./migrations")
                .run(&pool)
                .await
                .context("running in-memory migrations")?;

            Ok(Self { pool })
        }
    }

    fn sample_catalog() -> Catalog {
        let rfc_log = MergedLog {
            log_id: "log-rfc".to_string(),
            key: "KEY_RFC".to_string(),
            endpoint: LogEndpoint::Rfc6962 {
                url: "https://ct.example.com/argon/".to_string(),
            },
            chrome: Some(SourceLog {
                name: None,
                description: Some("Argon 2026h2".to_string()),
                mmd: 86400,
                dns: None,
                temporal_interval: None,
                log_type: None,
                state: Some(State::Readonly {
                    timestamp: Timestamp::UNIX_EPOCH,
                    version: None,
                    final_tree_head: FinalTreeHead {
                        sha256_root_hash: "AAAA".to_string(),
                        tree_size: 1000,
                    },
                }),
                tls_only: None,
                previous_operators: Vec::new(),
            }),
            apple: None,
        };
        let tiled_log = MergedLog {
            log_id: "log-tiled".to_string(),
            key: "KEY_TILED".to_string(),
            endpoint: LogEndpoint::Tiled {
                submission_url: "https://sub.example.com/".to_string(),
                monitoring_url: "https://mon.example.com/".to_string(),
            },
            chrome: None,
            apple: Some(SourceLog {
                name: Some("Sycamore".to_string()),
                description: Some("Sycamore 2026h2".to_string()),
                mmd: 86400,
                dns: None,
                temporal_interval: None,
                log_type: None,
                state: Some(State::Usable {
                    timestamp: Timestamp::UNIX_EPOCH,
                    version: Some("1.0".to_string()),
                }),
                tls_only: Some(true),
                previous_operators: Vec::new(),
            }),
        };

        Catalog {
            chrome: ListMeta {
                version: "101.3".to_string(),
                log_list_timestamp: Some(Timestamp::UNIX_EPOCH),
                is_all_logs: Some(true),
                asset_version: None,
                asset_version_v2: None,
            },
            apple: ListMeta {
                version: "525".to_string(),
                log_list_timestamp: None,
                is_all_logs: None,
                asset_version: Some(525),
                asset_version_v2: Some(2),
            },
            operators: vec![CatalogOperator {
                chrome_name: Some("Example Op".to_string()),
                apple_name: Some("Example Op Inc.".to_string()),
                email: vec!["ct@example.com".to_string()],
                logs: vec![rfc_log, tiled_log],
            }],
        }
    }

    #[tokio::test]
    async fn round_trips_catalog_and_tracks_progress() {
        let store = Store::in_memory().await.unwrap();
        assert!(store.load_catalog().await.unwrap().is_none());

        let catalog = sample_catalog();
        assert_eq!(store.save_catalog(&catalog).await.unwrap(), 2);

        // Load full catalog back from SQLite with zero network calls
        let loaded = store.load_catalog().await.unwrap().unwrap();
        assert_eq!(loaded.chrome.version, "101.3");
        assert_eq!(loaded.chrome.is_all_logs, Some(true));
        assert_eq!(loaded.apple.version, "525");
        assert_eq!(loaded.apple.asset_version, Some(525));
        assert_eq!(loaded.operators.len(), 1);
        assert_eq!(loaded.operators[0].name(), "Example Op");
        assert_eq!(
            loaded.operators[0].apple_name.as_deref(),
            Some("Example Op Inc.")
        );
        assert_eq!(loaded.operators[0].logs.len(), 2);
        assert_eq!(
            loaded.operators[0].logs[1].endpoint.url(),
            "https://mon.example.com/"
        );

        // Progress starts at 0 and preserves cursors across catalog re-syncs
        store.advance_index("log-rfc", 500, 1000).await.unwrap();
        assert_eq!(store.save_catalog(&catalog).await.unwrap(), 2);
        let p = store.get_progress("log-rfc").await.unwrap().unwrap();
        assert_eq!(p.next_index, 500);
        assert_eq!(p.tree_size, 1000);
        assert_eq!(p.final_tree_size, Some(1000));
        assert_eq!(p.status, ProgressStatus::Active);

        // Error preserves cursor, advancing to final_tree_size clears error & marks Done
        store.record_error("log-rfc", "HTTP 429").await.unwrap();
        let p = store.get_progress("log-rfc").await.unwrap().unwrap();
        assert_eq!(p.status, ProgressStatus::Error);
        assert_eq!(p.last_error.as_deref(), Some("HTTP 429"));
        assert_eq!(p.next_index, 500);

        store.advance_index("log-rfc", 1000, 1000).await.unwrap();
        let p = store.get_progress("log-rfc").await.unwrap().unwrap();
        assert_eq!(p.status, ProgressStatus::Done);
        assert_eq!(p.last_error, None);
        assert_eq!(p.next_index, 1000);

        assert_eq!(store.list_progress().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn update_tree_size_is_monotonic_and_clears_error() {
        let store = Store::in_memory().await.unwrap();
        store.save_catalog(&sample_catalog()).await.unwrap();

        store.update_tree_size("log-tiled", 250).await.unwrap();
        store.update_tree_size("log-tiled", 100).await.unwrap(); // stale smaller value ignored
        let p = store.get_progress("log-tiled").await.unwrap().unwrap();
        assert_eq!(p.tree_size, 250);
        assert_eq!(p.next_index, 0);

        // Error is cleared back to Active when update_tree_size succeeds
        store.record_error("log-tiled", "timeout").await.unwrap();
        store.update_tree_size("log-tiled", 300).await.unwrap();
        let p = store.get_progress("log-tiled").await.unwrap().unwrap();
        assert_eq!(p.status, ProgressStatus::Active);
        assert_eq!(p.last_error, None);
        assert_eq!(p.tree_size, 300);

        // advance_index also never regresses next_index or tree_size
        store.advance_index("log-tiled", 200, 300).await.unwrap();
        store.advance_index("log-tiled", 50, 100).await.unwrap();
        let p = store.get_progress("log-tiled").await.unwrap().unwrap();
        assert_eq!(p.next_index, 200);
        assert_eq!(p.tree_size, 300);
    }

    #[tokio::test]
    async fn progress_updates_fail_for_unknown_log_id() {
        let store = Store::in_memory().await.unwrap();

        assert!(store.update_tree_size("missing", 10).await.is_err());
        assert!(store.advance_index("missing", 5, 10).await.is_err());
        assert!(store.record_error("missing", "boom").await.is_err());
    }

    #[tokio::test]
    async fn resync_cleans_up_orphaned_operators_and_updates_source_json() {
        let store = Store::in_memory().await.unwrap();
        let mut catalog = sample_catalog();
        store.save_catalog(&catalog).await.unwrap();

        // Operator gets renamed and Chrome drops log-rfc (Apple picks it up)
        catalog.operators[0].chrome_name = Some("Renamed Op".to_string());
        let dropped_chrome = catalog.operators[0].logs[0].chrome.take();
        catalog.operators[0].logs[0].apple = dropped_chrome;
        store.save_catalog(&catalog).await.unwrap();

        let loaded = store.load_catalog().await.unwrap().unwrap();
        assert_eq!(loaded.operators.len(), 1);
        assert_eq!(loaded.operators[0].name(), "Renamed Op");
        assert!(loaded.operators[0].logs[0].chrome.is_none());
        assert!(loaded.operators[0].logs[0].apple.is_some());
    }

    #[tokio::test]
    async fn persists_across_reopen_on_disk() {
        let path = std::env::temp_dir().join(format!(
            "spoor_store_test_{}_{}.db",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        let url = format!("sqlite:{}", path.display());

        {
            let store = Store::open(&url).await.unwrap();
            store.save_catalog(&sample_catalog()).await.unwrap();
            store.advance_index("log-rfc", 42, 1000).await.unwrap();
        }

        {
            let reopened = Store::open(&url).await.unwrap();
            let catalog = reopened.load_catalog().await.unwrap().unwrap();
            assert_eq!(catalog.operators[0].logs.len(), 2);
            let p = reopened.get_progress("log-rfc").await.unwrap().unwrap();
            assert_eq!(p.next_index, 42);
            assert_eq!(p.tree_size, 1000);
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }
}
