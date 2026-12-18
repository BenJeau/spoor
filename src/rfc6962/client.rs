use serde::Deserialize;

use crate::rfc6962::log_entry::LogEntry;

pub struct Client {
    http_client: reqwest::Client,
}

#[derive(Deserialize, Debug)]
struct RawEntries {
    entries: Vec<RawEntry>,
}

#[derive(Deserialize, Debug)]
pub(super) struct RawEntry {
    pub leaf_input: String,
    pub extra_data: String,
}

#[derive(Deserialize, Debug)]
pub struct SignedTreeHead {
    pub tree_size: u64,
    pub timestamp: i64,
    pub sha256_root_hash: String,
    pub tree_head_signature: String,
}

impl Client {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self::from_http(crate::client::http_client()?))
    }

    pub(crate) fn from_http(http_client: reqwest::Client) -> Self {
        Self { http_client }
    }

    pub async fn get_entries(
        &self,
        base_url: &str,
        start: u64,
        end: u64,
    ) -> anyhow::Result<Vec<anyhow::Result<LogEntry>>> {
        let base_url = base_url.trim_end_matches('/');
        let url = format!("{base_url}/ct/v1/get-entries?start={start}&end={end}");
        let response = self.http_client.get(url).send().await?.error_for_status()?;
        let entries = response.json::<RawEntries>().await?.entries;
        Ok(entries.into_iter().map(LogEntry::try_from).collect())
    }

    pub async fn get_signed_tree_head(&self, base_url: &str) -> anyhow::Result<SignedTreeHead> {
        let base_url = base_url.trim_end_matches('/');
        let url = format!("{base_url}/ct/v1/get-sth");
        let response = self.http_client.get(url).send().await?.error_for_status()?;
        Ok(response.json().await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificate::EntryKind;

    #[test]
    fn parse_get_entries_fixture() {
        let raw = include_str!("../../tests/fixtures/rfc6962_get_entries.json");
        let batch: RawEntries = serde_json::from_str(raw).unwrap();
        assert_eq!(batch.entries.len(), 5);

        let entries: Vec<LogEntry> = batch
            .entries
            .into_iter()
            .map(|e| LogEntry::try_from(e).unwrap())
            .collect();

        // Entry 0: Precert with 4-cert chain (precert + precert signing CA + intermediate + root)
        assert_eq!(entries[0].version, 0);
        assert_eq!(entries[0].leaf_kind, 0);
        assert_eq!(entries[0].log_entry_kind, EntryKind::Precert);
        assert_eq!(
            entries[0].timestamp.to_string(),
            "2024-06-13T10:43:47.326Z"
        );
        assert_eq!(entries[0].certificates.len(), 4);
        assert_eq!(entries[0].certificates[0].serial, "06:1a:c3:2c:78:43:bc");
        assert_eq!(
            entries[0].certificates[0].subject_alt_names,
            ["flowers-to-the-world.com"]
        );

        // Entry 1: X509 final cert with 3-cert chain (leaf + intermediate + root)
        assert_eq!(entries[1].log_entry_kind, EntryKind::X509);
        assert_eq!(
            entries[1].timestamp.to_string(),
            "2024-06-13T12:43:41.858Z"
        );
        assert_eq!(entries[1].certificates.len(), 3);
        assert_eq!(entries[1].certificates[0].serial, "06:1a:c4:d9:4b:a7:8e");
        assert_eq!(
            entries[1].certificates[0].issuer,
            "C=GB, ST=London, O=Google UK Ltd., OU=Certificate Transparency, CN=Merge Delay Intermediate 1"
        );

        let precerts = entries
            .iter()
            .filter(|e| e.log_entry_kind == EntryKind::Precert)
            .count();
        let x509s = entries
            .iter()
            .filter(|e| e.log_entry_kind == EntryKind::X509)
            .count();
        assert_eq!((precerts, x509s), (3, 2));
    }
}
