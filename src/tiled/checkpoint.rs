use anyhow::{Context, Result, bail};
use base64::{Engine, prelude::BASE64_STANDARD};

const SIGNATURE_PREFIX: &str = "\u{2014} ";

#[derive(Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub tree_size: u64,
    pub root_hash: String,
    pub signatures: Vec<NoteSignature>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct NoteSignature {
    pub name: String,
    pub key_id: [u8; 4],
    pub signature: Vec<u8>,
}

impl Checkpoint {
    /// Parses a C2SP signed-note checkpoint (`origin\ntree_size\nroot_hash\n\n— ...`).
    pub fn parse(raw: &str) -> Result<Self> {
        let (body, sig_block) = raw
            .split_once("\n\n")
            .context("checkpoint missing signature separator")?;

        let mut lines = body.lines();
        let origin = lines
            .next()
            .filter(|line| !line.is_empty())
            .context("checkpoint missing origin")?
            .to_string();
        let tree_size = lines
            .next()
            .context("checkpoint missing tree size")?
            .parse::<u64>()
            .context("checkpoint has invalid tree size")?;
        let root_hash = lines
            .next()
            .filter(|line| !line.is_empty())
            .context("checkpoint missing root hash")?
            .to_string();

        let mut signatures = Vec::new();
        for line in sig_block.lines() {
            if line.is_empty() {
                continue;
            }
            let rest = line
                .strip_prefix(SIGNATURE_PREFIX)
                .with_context(|| format!("invalid note signature line: {line}"))?;
            let (name, encoded) = rest
                .split_once(' ')
                .with_context(|| format!("malformed note signature line: {line}"))?;
            let decoded = BASE64_STANDARD
                .decode(encoded)
                .with_context(|| format!("invalid base64 signature for {name}"))?;
            if decoded.len() < 4 {
                bail!("signature for {name} shorter than 4-byte key id");
            }
            let key_id: [u8; 4] = decoded[..4].try_into()?;
            signatures.push(NoteSignature {
                name: name.to_string(),
                key_id,
                signature: decoded[4..].to_vec(),
            });
        }

        if signatures.is_empty() {
            bail!("checkpoint has no signatures");
        }

        Ok(Self {
            origin,
            tree_size,
            root_hash,
            signatures,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_checkpoint() {
        let raw = "\
log.sycamore.ct.letsencrypt.org/2026h2
1149155170
P+N93By5XPPd4sBsPTCZ6ZKOks7ib+v0sdtAfj0w0mM=

— grease.invalid XwC6KkitSsb+ADJQVMu+BA==
— log.sycamore.ct.letsencrypt.org/2026h2 3ZyhWvQJGcZKzXPfqYYf7I5cTSuVmEwdQFdWn4kUuQ==
";
        let cp = Checkpoint::parse(raw).unwrap();
        assert_eq!(cp.origin, "log.sycamore.ct.letsencrypt.org/2026h2");
        assert_eq!(cp.tree_size, 1_149_155_170);
        assert_eq!(cp.root_hash, "P+N93By5XPPd4sBsPTCZ6ZKOks7ib+v0sdtAfj0w0mM=");
        assert_eq!(cp.signatures.len(), 2);
        assert_eq!(cp.signatures[0].name, "grease.invalid");
        assert_eq!(cp.signatures[1].name, cp.origin);
        assert_eq!(cp.signatures[1].key_id, [0xdd, 0x9c, 0xa1, 0x5a]);
    }

    #[test]
    fn parse_checkpoint_fixture() {
        let raw = include_str!("../../tests/fixtures/tiled_checkpoint.txt");
        let cp = Checkpoint::parse(raw).unwrap();
        assert_eq!(cp.origin, "log.sycamore.ct.letsencrypt.org/2026h2");
        assert_eq!(cp.tree_size, 1_149_155_170);
        assert_eq!(cp.root_hash, "P+N93By5XPPd4sBsPTCZ6ZKOks7ib+v0sdtAfj0w0mM=");
        assert_eq!(cp.signatures.len(), 4);
        assert_eq!(cp.signatures[0].name, "grease.invalid");
        assert_eq!(cp.signatures[1].name, cp.origin);
        assert_eq!(cp.signatures[2].name, cp.origin);
        assert_eq!(cp.signatures[3].name, cp.origin);
        assert_eq!(cp.signatures[3].key_id, [0xae, 0xe6, 0x24, 0x13]);
    }
}
