use std::collections::HashMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::join;

/// Schema: https://www.gstatic.com/ct/log_list/v3/log_list_schema.json
pub const GOOGLE_LOG_LIST_URL: &str = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json";

/// Schema: https://valid.apple.com/ct/log_list/current_log_list_schema.json
pub const APPLE_LOG_LIST_URL: &str = "https://valid.apple.com/ct/log_list/current_log_list.json";

impl LogList {
    async fn fetch(url: &str) -> Result<Self, reqwest::Error> {
        reqwest::get(url).await?.json().await
    }
}

/// Chrome and Apple lists merged by `log_id`.
///
/// Identity fields (`key`, URLs) are shared; publisher-specific metadata stays
/// on [`SourceLog`] so disagreeing states, names, and MMDs are preserved.
#[derive(Debug)]
pub struct Catalog {
    pub chrome: ListMeta,
    pub apple: ListMeta,
    pub operators: Vec<CatalogOperator>,
}

#[derive(Debug)]
pub struct ListMeta {
    pub version: String,
    pub log_list_timestamp: Option<Timestamp>,
    pub is_all_logs: Option<bool>,
    pub asset_version: Option<u64>,
    pub asset_version_v2: Option<u64>,
}

#[derive(Debug)]
pub struct CatalogOperator {
    pub chrome_name: Option<String>,
    pub apple_name: Option<String>,
    pub email: Vec<String>,
    pub logs: Vec<MergedLog>,
}

#[derive(Debug, Clone)]
pub enum LogEndpoint {
    Rfc6962 {
        url: String,
    },
    Tiled {
        submission_url: String,
        monitoring_url: String,
    },
}

#[derive(Debug)]
pub struct MergedLog {
    pub log_id: String,
    pub key: String,
    pub endpoint: LogEndpoint,
    pub chrome: Option<SourceLog>,
    pub apple: Option<SourceLog>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SourceLog {
    pub name: Option<String>,
    pub description: Option<String>,
    pub mmd: u64,
    pub dns: Option<String>, // Hostname, should be parsed?
    pub temporal_interval: Option<TemporalInterval>,
    pub log_type: Option<LogType>,
    pub state: Option<State>,
    pub tls_only: Option<bool>,
    #[serde(default)]
    pub previous_operators: Vec<PreviousOperator>,
}

impl Catalog {
    pub async fn get() -> Result<Self, reqwest::Error> {
        let (chrome_list, apple_list) = join!(
            LogList::fetch(GOOGLE_LOG_LIST_URL),
            LogList::fetch(APPLE_LOG_LIST_URL)
        );
        Ok(Self::merge(chrome_list?, apple_list?))
    }

    pub fn merge(chrome: LogList, apple: LogList) -> Self {
        let chrome_meta = ListMeta::from(&chrome);
        let apple_meta = ListMeta::from(&apple);

        let mut operators = Vec::new();
        let mut op_by_name = HashMap::new();
        let mut logs_by_id = HashMap::new();

        for op in chrome.operators {
            let op_idx = operators.len();
            op_by_name.insert(op.name.clone(), op_idx);

            let mut logs = Vec::with_capacity(op.logs.len() + op.tiled_logs.len());
            for (common, endpoint) in iter_logs(op.logs, op.tiled_logs) {
                logs_by_id.insert(common.log_id.clone(), (op_idx, logs.len()));
                logs.push(MergedLog {
                    log_id: common.log_id,
                    key: common.key,
                    endpoint,
                    chrome: Some(common.source),
                    apple: None,
                });
            }

            operators.push(CatalogOperator {
                chrome_name: Some(op.name),
                apple_name: None,
                email: op.email,
                logs,
            });
        }

        for op in apple.operators {
            let target_idx = op_by_name.get(&op.name).copied().or_else(|| {
                op.logs
                    .iter()
                    .map(|log| &log.common.log_id)
                    .chain(op.tiled_logs.iter().map(|log| &log.common.log_id))
                    .find_map(|id| logs_by_id.get(id).map(|&(idx, _)| idx))
            });

            let op_idx = match target_idx {
                Some(idx) => {
                    let group = &mut operators[idx];
                    if group.apple_name.is_none() {
                        group.apple_name = Some(op.name);
                    }
                    for email in op.email {
                        if !group.email.contains(&email) {
                            group.email.push(email);
                        }
                    }
                    idx
                }
                None => {
                    let idx = operators.len();
                    operators.push(CatalogOperator {
                        chrome_name: None,
                        apple_name: Some(op.name),
                        email: op.email,
                        logs: Vec::new(),
                    });
                    idx
                }
            };

            for (common, endpoint) in iter_logs(op.logs, op.tiled_logs) {
                if let Some(&(existing_op, existing_log)) = logs_by_id.get(&common.log_id) {
                    operators[existing_op].logs[existing_log].apple = Some(common.source);
                } else {
                    operators[op_idx].logs.push(MergedLog {
                        log_id: common.log_id,
                        key: common.key,
                        endpoint,
                        chrome: None,
                        apple: Some(common.source),
                    });
                }
            }
        }

        Self {
            chrome: chrome_meta,
            apple: apple_meta,
            operators,
        }
    }
}

impl From<&LogList> for ListMeta {
    fn from(list: &LogList) -> Self {
        Self {
            version: list.version.clone(),
            log_list_timestamp: list.log_list_timestamp,
            is_all_logs: list.is_all_logs,
            asset_version: list.asset_version,
            asset_version_v2: list.asset_version_v2,
        }
    }
}

impl CatalogOperator {
    pub fn name(&self) -> &str {
        self.chrome_name
            .as_deref()
            .or(self.apple_name.as_deref())
            .unwrap_or("")
    }
}

impl LogEndpoint {
    pub fn url(&self) -> &str {
        match self {
            LogEndpoint::Rfc6962 { url } => url,
            LogEndpoint::Tiled { monitoring_url, .. } => monitoring_url,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            LogEndpoint::Rfc6962 { .. } => "rfc6962",
            LogEndpoint::Tiled { .. } => "tiled",
        }
    }
}

impl MergedLog {
    pub fn description(&self) -> Option<&str> {
        self.chrome
            .as_ref()
            .and_then(|source| source.description.as_deref())
            .or_else(|| {
                self.apple
                    .as_ref()
                    .and_then(|source| source.description.as_deref())
            })
    }

    pub fn sources(&self) -> &'static str {
        match (self.chrome.is_some(), self.apple.is_some()) {
            (true, true) => "chrome+apple",
            (true, false) => "chrome",
            (false, true) => "apple",
            (false, false) => "",
        }
    }
}

fn iter_logs(
    logs: Vec<Log>,
    tiled_logs: Vec<TiledLog>,
) -> impl Iterator<Item = (BaseLog, LogEndpoint)> {
    let rfc = logs
        .into_iter()
        .map(|log| (log.common, LogEndpoint::Rfc6962 { url: log.url }));
    let tiled = tiled_logs.into_iter().map(|log| {
        (
            log.common,
            LogEndpoint::Tiled {
                submission_url: log.submission_url,
                monitoring_url: log.monitoring_url,
            },
        )
    });
    rfc.chain(tiled)
}

#[derive(Deserialize, Serialize)]
pub struct LogList {
    pub version: String,
    pub log_list_timestamp: Option<Timestamp>,
    pub is_all_logs: Option<bool>,
    #[serde(rename = "assetVersion")]
    pub asset_version: Option<u64>,
    #[serde(rename = "assetVersionV2")]
    pub asset_version_v2: Option<u64>,
    pub operators: Vec<Operator>,
}

#[derive(Deserialize, Serialize)]
pub struct Operator {
    pub name: String,
    pub email: Vec<String>,
    pub logs: Vec<Log>,
    pub tiled_logs: Vec<TiledLog>,
}

#[derive(Deserialize, Serialize)]
pub struct Log {
    #[serde(flatten)]
    pub common: BaseLog,
    pub url: String,
}

#[derive(Deserialize, Serialize)]
pub struct TiledLog {
    #[serde(flatten)]
    pub common: BaseLog,
    pub submission_url: String,
    pub monitoring_url: String,
}

#[derive(Deserialize, Serialize)]
pub struct BaseLog {
    pub key: String,
    pub log_id: String,
    #[serde(flatten)]
    pub source: SourceLog,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PreviousOperator {
    pub name: String,
    pub end_time: Timestamp,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogType {
    Test,
    Prod,
    MonitoringOnly,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Pending {
        timestamp: Timestamp,
        version: Option<String>,
    },
    Qualified {
        timestamp: Timestamp,
        version: Option<String>,
    },
    Usable {
        timestamp: Timestamp,
        version: Option<String>,
    },
    Readonly {
        timestamp: Timestamp,
        version: Option<String>,
        final_tree_head: FinalTreeHead,
    },
    Retired {
        timestamp: Timestamp,
        version: Option<String>,
    },
    Rejected {
        timestamp: Timestamp,
        version: Option<String>,
    },
}

impl State {
    pub fn kind(&self) -> String {
        match self {
            State::Rejected { .. } => "rejected".to_string(),
            State::Usable { .. } => "usable".to_string(),
            State::Pending { .. } => "pending".to_string(),
            State::Retired { .. } => "retired".to_string(),
            State::Qualified { .. } => "qualified".to_string(),
            State::Readonly { .. } => "readonly".to_string(),
        }
    }

    pub fn timestamp(&self) -> Timestamp {
        match self {
            State::Rejected { timestamp, .. }
            | State::Usable { timestamp, .. }
            | State::Pending { timestamp, .. }
            | State::Retired { timestamp, .. }
            | State::Qualified { timestamp, .. }
            | State::Readonly { timestamp, .. } => *timestamp,
        }
    }

    pub fn version(&self) -> Option<&str> {
        match self {
            State::Rejected { version, .. }
            | State::Usable { version, .. }
            | State::Pending { version, .. }
            | State::Retired { version, .. }
            | State::Qualified { version, .. }
            | State::Readonly { version, .. } => version.as_deref(),
        }
    }

    pub fn final_tree_head_sha256_root_hash(&self) -> Option<String> {
        match self {
            State::Readonly {
                final_tree_head, ..
            } => Some(final_tree_head.sha256_root_hash.clone()),
            _ => None,
        }
    }

    pub fn final_tree_head_tree_size(&self) -> Option<u64> {
        match self {
            State::Readonly {
                final_tree_head, ..
            } => Some(final_tree_head.tree_size),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct FinalTreeHead {
    pub sha256_root_hash: String,
    pub tree_size: u64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TemporalInterval {
    pub start_inclusive: Timestamp,
    pub end_exclusive: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_keeps_per_source_state_and_joins_renamed_operators() {
        let chrome: LogList = serde_json::from_str(
            r#"{
                "version": "101.3", "is_all_logs": true, "log_list_timestamp": "2026-12-18T13:37:27Z",
                "operators": [{
                    "name": "IPng Networks", "email": ["ct-ops@ipng.ch"],
                    "logs": [
                        { "log_id": "shared-rfc", "key": "k1", "url": "https://rfc.example/shared", "mmd": 86400, "description": "IPng RFC",
                          "state": { "readonly": { "timestamp": "2026-07-01T00:00:00Z", "final_tree_head": { "sha256_root_hash": "abc", "tree_size": 1 } } } },
                        { "log_id": "chrome-rfc", "key": "k2", "url": "https://rfc.example/chrome", "mmd": 86400 }
                    ],
                    "tiled_logs": [
                        { "log_id": "shared-tiled", "key": "k3", "submission_url": "https://s.example", "monitoring_url": "https://m.example", "mmd": 60 }
                    ]
                }]
            }"#,
        )
        .unwrap();

        let apple: LogList = serde_json::from_str(
            r#"{
                "version": "525", "assetVersion": 33, "assetVersionV2": 1014,
                "operators": [
                    {
                        "name": "IPng GmbH", "email": ["ct-ops@ipng.ch", "alt@ipng.ch"],
                        "logs": [
                            { "log_id": "shared-rfc", "key": "k1", "url": "https://rfc.example/shared", "mmd": 86400,
                              "state": { "usable": { "timestamp": "2026-06-01T00:00:00Z", "version": "500" } } },
                            { "log_id": "apple-rfc", "key": "k4", "url": "https://rfc.example/apple", "mmd": 86400 }
                        ],
                        "tiled_logs": [
                            { "log_id": "shared-tiled", "key": "k3", "submission_url": "https://s.example", "monitoring_url": "https://m.example", "mmd": 86400, "tls_only": true }
                        ]
                    },
                    {
                        "name": "StartCom", "email": ["ct@startssl.com"],
                        "logs": [{ "log_id": "startcom", "key": "k5", "url": "https://start.example", "mmd": 86400 }],
                        "tiled_logs": []
                    }
                ]
            }"#,
        )
        .unwrap();

        let catalog = Catalog::merge(chrome, apple);
        assert_eq!(catalog.operators.len(), 2);

        let ipng = &catalog.operators[0];
        assert_eq!(ipng.name(), "IPng Networks");
        assert_eq!(ipng.apple_name.as_deref(), Some("IPng GmbH"));
        assert_eq!(ipng.email, vec!["ct-ops@ipng.ch", "alt@ipng.ch"]);
        assert_eq!(ipng.logs.len(), 4);

        let shared = &ipng.logs[0];
        assert_eq!(shared.sources(), "chrome+apple");
        assert_eq!(
            shared
                .chrome
                .as_ref()
                .unwrap()
                .state
                .as_ref()
                .unwrap()
                .kind(),
            "readonly"
        );
        let apple_state = shared.apple.as_ref().unwrap().state.as_ref().unwrap();
        assert_eq!(apple_state.kind(), "usable");
        assert_eq!(apple_state.version(), Some("500"));

        assert_eq!(ipng.logs[1].sources(), "chrome");
        assert_eq!(ipng.logs[3].sources(), "apple");

        let tiled = &ipng.logs[2];
        assert!(matches!(tiled.endpoint, LogEndpoint::Tiled { .. }));
        assert_eq!(tiled.chrome.as_ref().unwrap().mmd, 60);
        assert_eq!(tiled.apple.as_ref().unwrap().mmd, 86400);
        assert_eq!(tiled.apple.as_ref().unwrap().tls_only, Some(true));

        assert_eq!(catalog.operators[1].name(), "StartCom");
        assert_eq!(catalog.operators[1].logs[0].sources(), "apple");
    }
}
