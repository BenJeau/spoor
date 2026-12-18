use std::time::Duration;

use anyhow::{Context, Result};
use jiff::Timestamp;

use crate::certificate::{Certificate, EntryKind};
use crate::log_list::LogEndpoint;
use crate::rfc6962;
use crate::tiled;

const REQUEST_TIMEOUT_SECS: u64 = 5;
static APP_USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

pub(crate) fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
        .user_agent(APP_USER_AGENT)
        .build()?)
}

#[derive(Debug)]
pub struct TreeHead {
    pub tree_size: u64,
    pub root_hash: String,
    pub timestamp: Option<Timestamp>,
    pub signature: Option<String>,
}

#[derive(Debug)]
pub struct Entry {
    pub timestamp: Timestamp,
    pub kind: EntryKind,
    pub certificates: Vec<Certificate>,
}

pub struct Client {
    pub rfc6962: rfc6962::client::Client,
    pub tiled: tiled::client::Client,
}

impl Client {
    pub fn new() -> Result<Self> {
        let http = http_client()?;
        Ok(Self {
            rfc6962: rfc6962::client::Client::from_http(http.clone()),
            tiled: tiled::client::Client::from_http(http),
        })
    }

    pub async fn get_tree_head(&self, endpoint: &LogEndpoint) -> Result<TreeHead> {
        match endpoint {
            LogEndpoint::Rfc6962 { url } => {
                let sth = self.rfc6962.get_signed_tree_head(url).await?;
                let timestamp = Timestamp::from_millisecond(sth.timestamp)
                    .context("signed tree head has an invalid timestamp")?;
                Ok(TreeHead {
                    tree_size: sth.tree_size,
                    root_hash: sth.sha256_root_hash,
                    timestamp: Some(timestamp),
                    signature: Some(sth.tree_head_signature),
                })
            }
            LogEndpoint::Tiled { monitoring_url, .. } => {
                let cp = self.tiled.get_checkpoint(monitoring_url).await?;
                Ok(TreeHead {
                    tree_size: cp.tree_size,
                    root_hash: cp.root_hash,
                    timestamp: None,
                    signature: None,
                })
            }
        }
    }

    pub async fn get_entries(
        &self,
        endpoint: &LogEndpoint,
        start: u64,
        end: u64,
    ) -> Result<Vec<Result<Entry>>> {
        match endpoint {
            LogEndpoint::Rfc6962 { url } => {
                let entries = self.rfc6962.get_entries(url, start, end).await?;
                Ok(entries
                    .into_iter()
                    .map(|res| {
                        res.map(|entry| Entry {
                            timestamp: entry.timestamp,
                            kind: entry.log_entry_kind,
                            certificates: entry.certificates,
                        })
                    })
                    .collect())
            }
            LogEndpoint::Tiled { monitoring_url, .. } => {
                let cp = self.tiled.get_checkpoint(monitoring_url).await?;
                let raw_entries = self
                    .tiled
                    .get_entries(monitoring_url, start, end, cp.tree_size)
                    .await?;
                let mut entries = Vec::with_capacity(raw_entries.len());
                for res in raw_entries {
                    let entry = match res {
                        Ok(leaf) => {
                            let mut certificates =
                                Vec::with_capacity(1 + leaf.issuer_fingerprints.len());
                            certificates.push(leaf.certificate);
                            let mut issuer_err = None;
                            for fp in &leaf.issuer_fingerprints {
                                match self.tiled.get_issuer(monitoring_url, fp).await {
                                    Ok(cert) => certificates.push(cert),
                                    Err(err) => {
                                        issuer_err = Some(err);
                                        break;
                                    }
                                }
                            }
                            match issuer_err {
                                Some(err) => Err(err),
                                None => Ok(Entry {
                                    timestamp: leaf.timestamp,
                                    kind: leaf.kind,
                                    certificates,
                                }),
                            }
                        }
                        Err(err) => Err(err),
                    };
                    entries.push(entry);
                }
                Ok(entries)
            }
        }
    }
}
