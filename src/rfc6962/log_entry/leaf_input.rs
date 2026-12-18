use anyhow::Context;
use base64::{Engine, prelude::BASE64_STANDARD};
use jiff::Timestamp;

use crate::certificate::{Certificate, EntryKind};
use crate::cursor::Cursor;

#[derive(Debug)]
pub struct LeafInput {
    pub version: u8,
    pub leaf_kind: u8,
    pub timestamp: Timestamp,
    pub log_entry_kind: EntryKind,
    pub certificate: Option<Certificate>,
}

impl LeafInput {
    pub fn parse(data: String) -> anyhow::Result<Self> {
        let entry_buffer = BASE64_STANDARD.decode(data)?;
        let mut cursor = Cursor::new(&entry_buffer);

        let version = cursor.read_u8().context("leaf_input version")?;
        let leaf_kind = cursor.read_u8().context("leaf_input leaf_type")?;
        let timestamp_ms = cursor.read_u64().context("leaf_input timestamp")?;
        let timestamp = Timestamp::from_millisecond(
            i64::try_from(timestamp_ms).context("leaf_input timestamp overflow")?,
        )?;
        let log_entry_kind: EntryKind = cursor
            .read_u16()
            .context("leaf_input entry_type")?
            .try_into()?;

        let certificate = match log_entry_kind {
            EntryKind::X509 => {
                let cert_der = cursor.read_u24_vec().context("leaf_input certificate")?;
                Some(Certificate::from_der(cert_der)?)
            }
            EntryKind::Precert => None,
        };

        Ok(Self {
            version,
            leaf_kind,
            timestamp,
            log_entry_kind,
            certificate,
        })
    }
}
