use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::{Result, bail};
use reqwest::StatusCode;

use crate::certificate::Certificate;
use crate::tiled::checkpoint::Checkpoint;
use crate::tiled::tile::{TILE_WIDTH, TileLeaf, data_tile_path, parse_data_tile};

pub struct Client {
    http_client: reqwest::Client,
    issuer_cache: Mutex<HashMap<[u8; 32], Certificate>>,
}

impl Client {
    pub fn new() -> Result<Self> {
        Ok(Self::from_http(crate::client::http_client()?))
    }

    pub(crate) fn from_http(http_client: reqwest::Client) -> Self {
        Self {
            http_client,
            issuer_cache: Mutex::new(HashMap::new()),
        }
    }

    pub async fn get_checkpoint(&self, monitoring_url: &str) -> Result<Checkpoint> {
        let base_url = monitoring_url.trim_end_matches('/');
        let url = format!("{base_url}/checkpoint");
        let text = self
            .http_client
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        Checkpoint::parse(&text)
    }

    pub async fn get_data_tile(
        &self,
        monitoring_url: &str,
        tile_index: u64,
        partial_width: Option<u8>,
    ) -> Result<Vec<Result<TileLeaf>>> {
        let base_url = monitoring_url.trim_end_matches('/');
        let url = format!("{base_url}/{}", data_tile_path(tile_index, partial_width));
        let response = self.http_client.get(url).send().await?;

        // Per C2SP static-ct-api, logs may drop a partial tile once the full tile is published.
        let response = if partial_width.is_some() && response.status() == StatusCode::NOT_FOUND {
            let full_url = format!("{base_url}/{}", data_tile_path(tile_index, None));
            self.http_client.get(full_url).send().await?
        } else {
            response
        };

        let bytes = response.error_for_status()?.bytes().await?;
        parse_data_tile(&bytes)
    }

    pub async fn get_entries(
        &self,
        monitoring_url: &str,
        start: u64,
        end: u64,
        tree_size: u64,
    ) -> Result<Vec<Result<TileLeaf>>> {
        if end < start {
            bail!("end index {end} is before start index {start}");
        }
        if end >= tree_size {
            bail!("end index {end} is out of range for tree size {tree_size}");
        }

        let first_tile = start / TILE_WIDTH;
        let last_tile = end / TILE_WIDTH;
        let full_tiles = tree_size / TILE_WIDTH;
        let trailing = (tree_size % TILE_WIDTH) as u8;

        let mut results = Vec::with_capacity((end - start + 1) as usize);
        for tile_index in first_tile..=last_tile {
            let partial = (tile_index == full_tiles && trailing > 0).then_some(trailing);
            let tile = self
                .get_data_tile(monitoring_url, tile_index, partial)
                .await?;

            let tile_start = tile_index * TILE_WIDTH;
            let slice_start = start.saturating_sub(tile_start) as usize;
            let slice_end = (end - tile_start).min(TILE_WIDTH - 1) as usize;

            for leaf in tile
                .into_iter()
                .skip(slice_start)
                .take(slice_end - slice_start + 1)
            {
                results.push(leaf);
            }
        }

        Ok(results)
    }

    pub async fn get_issuer(
        &self,
        monitoring_url: &str,
        fingerprint: &[u8; 32],
    ) -> Result<Certificate> {
        if let Some(cached) = self
            .issuer_cache
            .lock()
            .expect("issuer cache mutex poisoned")
            .get(fingerprint)
            .cloned()
        {
            return Ok(cached);
        }

        let base_url = monitoring_url.trim_end_matches('/');
        let hex: String = fingerprint.iter().map(|b| format!("{b:02x}")).collect();
        let url = format!("{base_url}/issuer/{hex}");
        let bytes = self
            .http_client
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        let cert = Certificate::from_der(&bytes)?;
        self.issuer_cache
            .lock()
            .expect("issuer cache mutex poisoned")
            .insert(*fingerprint, cert.clone());
        Ok(cert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore]
    async fn live_sycamore_checkpoint_tile_and_issuer() {
        let url = "https://mon.sycamore.ct.letsencrypt.org/2026h2/";
        let client = Client::new().unwrap();

        let cp = client.get_checkpoint(url).await.unwrap();
        assert_eq!(cp.origin, "log.sycamore.ct.letsencrypt.org/2026h2");
        assert!(cp.tree_size > 256);

        let entries = client.get_entries(url, 0, 4, cp.tree_size).await.unwrap();
        assert_eq!(entries.len(), 5);

        let first = entries[0].as_ref().unwrap();
        assert_eq!(first.leaf_index, Some(0));
        assert!(!first.issuer_fingerprints.is_empty());

        let issuer = client
            .get_issuer(url, &first.issuer_fingerprints[0])
            .await
            .unwrap();
        assert!(!issuer.subject.is_empty());
    }
}
