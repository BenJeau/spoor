use anyhow::{Result, bail};

/// Bounds-checked big-endian binary reader for CT wire formats.
pub struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.bytes.len() < len {
            bail!(
                "unexpected EOF: needed {len} bytes, {} remaining",
                self.bytes.len()
            );
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Ok(head)
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_exact(1)?[0])
    }

    pub fn read_u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.read_exact(2)?.try_into()?))
    }

    pub fn read_u24(&mut self) -> Result<usize> {
        let b = self.read_exact(3)?;
        Ok(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize))
    }

    pub fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.read_exact(8)?.try_into()?))
    }

    pub fn read_u16_vec(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u16()? as usize;
        self.read_exact(len)
    }

    pub fn read_u24_vec(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u24()?;
        self.read_exact(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_u24_values() {
        assert_eq!(Cursor::new(&[0, 0, 0]).read_u24().unwrap(), 0);
        assert_eq!(Cursor::new(&[0, 0, 1]).read_u24().unwrap(), 1);
        assert_eq!(Cursor::new(&[0, 1, 0]).read_u24().unwrap(), 256);
        assert_eq!(Cursor::new(&[1, 0, 0]).read_u24().unwrap(), 65_536);
        assert_eq!(
            Cursor::new(&[u8::MAX, u8::MAX, u8::MAX])
                .read_u24()
                .unwrap(),
            16_777_215
        );
        assert!(Cursor::new(&[0, 1]).read_u24().is_err());
    }
}
