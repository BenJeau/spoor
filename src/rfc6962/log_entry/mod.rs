use jiff::Timestamp;

use crate::certificate::{Certificate, EntryKind};
use crate::rfc6962::client::RawEntry;

mod extra_data;
mod leaf_input;

#[derive(Debug)]
pub struct LogEntry {
    pub version: u8,
    pub leaf_kind: u8,
    pub timestamp: Timestamp,
    pub log_entry_kind: EntryKind,
    pub certificates: Vec<Certificate>,
}

impl TryFrom<RawEntry> for LogEntry {
    type Error = anyhow::Error;

    fn try_from(raw_entry: RawEntry) -> Result<Self, Self::Error> {
        let leaf_input = leaf_input::LeafInput::parse(raw_entry.leaf_input)?;
        let extra_data =
            extra_data::ExtraData::parse(raw_entry.extra_data, leaf_input.log_entry_kind)?;

        let certificates = leaf_input
            .certificate
            .into_iter()
            .chain(extra_data.certificates)
            .collect();

        Ok(Self {
            version: leaf_input.version,
            leaf_kind: leaf_input.leaf_kind,
            timestamp: leaf_input.timestamp,
            log_entry_kind: leaf_input.log_entry_kind,
            certificates,
        })
    }
}
