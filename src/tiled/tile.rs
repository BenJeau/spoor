use anyhow::{Context, Result, bail};
use jiff::Timestamp;

use crate::certificate::{Certificate, EntryKind};
use crate::cursor::Cursor;

pub const TILE_WIDTH: u64 = 256;

const LEAF_INDEX_EXTENSION_TYPE: u8 = 0;

#[derive(Debug)]
pub struct TileLeaf {
    pub timestamp: Timestamp,
    pub kind: EntryKind,
    pub leaf_index: Option<u64>,
    pub certificate: Certificate,
    pub issuer_fingerprints: Vec<[u8; 32]>,
}

/// Encodes a tile index into 3-digit path segments (`1234067` -> `x001/x234/067`).
pub fn encode_tile_index(mut index: u64) -> String {
    let mut parts = vec![format!("{:03}", index % 1000)];
    index /= 1000;
    while index > 0 {
        parts.push(format!("x{:03}", index % 1000));
        index /= 1000;
    }
    parts.reverse();
    parts.join("/")
}

/// Builds the relative data tile path (e.g. `tile/data/x001/000` or `tile/data/000.p/42`).
pub fn data_tile_path(tile_index: u64, partial_width: Option<u8>) -> String {
    let encoded = encode_tile_index(tile_index);
    match partial_width {
        Some(width) => format!("tile/data/{encoded}.p/{width}"),
        None => format!("tile/data/{encoded}"),
    }
}

/// Parses a static-ct-api data tile into its sequence of `TileLeaf` entries.
pub fn parse_data_tile(data: &[u8]) -> Result<Vec<Result<TileLeaf>>> {
    let mut cursor = Cursor::new(data);
    let mut entries = Vec::new();

    while !cursor.is_empty() {
        let leaf = parse_tile_leaf(&mut cursor)?;
        entries.push(leaf);
    }

    Ok(entries)
}

fn parse_tile_leaf(cursor: &mut Cursor<'_>) -> Result<Result<TileLeaf>> {
    let timestamp_ms = cursor.read_u64().context("tile leaf timestamp")?;
    let timestamp = Timestamp::from_millisecond(
        i64::try_from(timestamp_ms).context("tile leaf timestamp overflow")?,
    )?;
    let kind: EntryKind = cursor
        .read_u16()
        .context("tile leaf entry_type")?
        .try_into()?;

    let cert_der = match kind {
        EntryKind::X509 => cursor.read_u24_vec().context("x509_entry certificate")?,
        EntryKind::Precert => {
            let _issuer_key_hash = cursor.read_exact(32).context("precert issuer_key_hash")?;
            let _tbs = cursor.read_u24_vec().context("precert tbs_certificate")?;
            &[]
        }
    };

    let extensions = cursor.read_u16_vec().context("tile leaf extensions")?;
    let leaf_index = parse_leaf_index_extension(extensions)?;

    let cert_der = match kind {
        EntryKind::X509 => cert_der,
        EntryKind::Precert => cursor.read_u24_vec().context("pre_certificate")?,
    };

    let chain_bytes = cursor.read_u16_vec().context("certificate_chain")?;
    if chain_bytes.len() % 32 != 0 {
        bail!(
            "certificate_chain length {} is not a multiple of 32",
            chain_bytes.len()
        );
    }
    let issuer_fingerprints = chain_bytes
        .chunks_exact(32)
        .map(|chunk| chunk.try_into().expect("32-byte fingerprint"))
        .collect();

    Ok(Certificate::from_der(cert_der).map(|certificate| TileLeaf {
        timestamp,
        kind,
        leaf_index,
        certificate,
        issuer_fingerprints,
    }))
}

fn parse_leaf_index_extension(extensions: &[u8]) -> Result<Option<u64>> {
    let mut cursor = Cursor::new(extensions);
    let mut leaf_index = None;
    while !cursor.is_empty() {
        let ext_type = cursor.read_u8().context("extension type")?;
        let ext_data = cursor.read_u16_vec().context("extension data")?;
        if ext_type == LEAF_INDEX_EXTENSION_TYPE {
            if ext_data.len() != 5 {
                bail!(
                    "leaf_index extension expected 5 bytes, got {}",
                    ext_data.len()
                );
            }
            let mut bytes = [0u8; 8];
            bytes[3..].copy_from_slice(ext_data);
            leaf_index = Some(u64::from_be_bytes(bytes));
        }
    }
    Ok(leaf_index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tile_index_encoding() {
        assert_eq!(encode_tile_index(0), "000");
        assert_eq!(encode_tile_index(42), "042");
        assert_eq!(encode_tile_index(999), "999");
        assert_eq!(encode_tile_index(1000), "x001/000");
        assert_eq!(encode_tile_index(1_234_067), "x001/x234/067");
        assert_eq!(data_tile_path(42, None), "tile/data/042");
        assert_eq!(data_tile_path(42, Some(7)), "tile/data/042.p/7");
    }

    #[test]
    fn leaf_index_extension_parsing() {
        // type=0, len=5, value=0x00_00_01_00_02 = 65538
        let ext = [0x00, 0x00, 0x05, 0x00, 0x00, 0x01, 0x00, 0x02];
        assert_eq!(parse_leaf_index_extension(&ext).unwrap(), Some(65538));
    }
}
