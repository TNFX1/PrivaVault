//! Reed-Solomon error correction for v3 vaults that ask for it.
//!
//! The logical byte stream is cut into blocks of [`DATA`] bytes; each block is stored followed by
//! [`PARITY`] parity bytes (the last block may be shorter). Up to `PARITY / 2` damaged bytes per block
//! are repaired while reading. Blocks are independent, so seeking stays cheap. Repairs are not trusted
//! on their own: everything read through here is still authenticated by AES-GCM afterwards.

use crate::error::{Error, IoContext, Result};
use reed_solomon::{Decoder, Encoder};
use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom, Write};

pub const DATA: usize = 128;
pub const PARITY: usize = 8;
const BLOCK: u64 = (DATA + PARITY) as u64;

/// Stored size of `logical` bytes.
pub fn encoded_len(logical: u64) -> u64 {
    logical + logical.div_ceil(DATA as u64) * PARITY as u64
}

/// Logical size of an encoded stream of `encoded` bytes, or `None` if no stream has that size.
pub fn logical_len(encoded: u64) -> Option<u64> {
    let rem = encoded % BLOCK;
    let full = encoded / BLOCK * DATA as u64;
    match rem {
        0 => Some(full),
        r if r > PARITY as u64 => Some(full + r - PARITY as u64),
        _ => None,
    }
}

pub struct EccWriter<W: Write> {
    inner: W,
    enc: Encoder,
    buf: Vec<u8>,
}

impl<W: Write> EccWriter<W> {
    pub fn new(inner: W) -> Self {
        EccWriter { inner, enc: Encoder::new(PARITY), buf: Vec::with_capacity(DATA) }
    }

    fn flush_block(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let coded = self.enc.encode(&self.buf);
            self.inner.write_all(&coded)?;
            self.buf.clear();
        }
        Ok(())
    }

    /// Write the last (possibly short) block and hand back the inner writer.
    pub fn finish(mut self) -> Result<W> {
        self.flush_block().ctx(|| "cannot write vault".into())?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for EccWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let n = data.len();
        while !data.is_empty() {
            let take = (DATA - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == DATA {
                self.flush_block()?;
            }
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub struct EccReader<R: Read + Seek> {
    inner: R,
    encoded: u64,
    logical: u64,
    pos: u64,
    dec: Decoder,
    cached: Option<(u64, Vec<u8>)>,
    fixes: HashMap<u64, usize>,
}

impl<R: Read + Seek> EccReader<R> {
    /// `inner` must be positioned anywhere; `encoded_len` is the size of the encoded region, which
    /// starts at `inner`'s offset 0.
    pub fn new(inner: R, encoded_len: u64) -> Result<Self> {
        let logical = logical_len(encoded_len).ok_or(Error::Corrupted("file is truncated or has extra data"))?;
        Ok(EccReader {
            inner,
            encoded: encoded_len,
            logical,
            pos: 0,
            dec: Decoder::new(PARITY),
            cached: None,
            fixes: HashMap::new(),
        })
    }

    pub fn logical_len(&self) -> u64 {
        self.logical
    }

    /// Damaged bytes repaired so far (each block counted once).
    pub fn repaired(&self) -> u64 {
        self.fixes.values().map(|&n| n as u64).sum()
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    fn load(&mut self, block: u64) -> Result<&[u8]> {
        if self.cached.as_ref().map(|c| c.0) != Some(block) {
            let start = block * BLOCK;
            let len = (self.encoded - start).min(BLOCK) as usize;
            let mut raw = vec![0u8; len];
            self.inner.seek(SeekFrom::Start(start)).ctx(|| "cannot read vault".into())?;
            self.inner.read_exact(&mut raw).map_err(|_| Error::Corrupted("unexpected end of file"))?;
            let data = if self.dec.is_corrupted(&raw) {
                let (fixed, n) =
                    self.dec.correct_err_count(&raw, None).map_err(|_| Error::Corrupted("damaged beyond repair"))?;
                self.fixes.insert(block, n);
                fixed.data().to_vec()
            } else {
                raw.truncate(len - PARITY);
                raw
            };
            self.cached = Some((block, data));
        }
        Ok(&self.cached.as_ref().unwrap().1)
    }
}

impl<R: Read + Seek> Read for EccReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.pos >= self.logical {
            return Ok(0);
        }
        let block = self.pos / DATA as u64;
        let from = (self.pos % DATA as u64) as usize;
        let data = self.load(block).map_err(io::Error::other)?;
        let n = (data.len() - from).min(out.len());
        out[..n].copy_from_slice(&data[from..from + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for EccReader<R> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let new = match to {
            SeekFrom::Start(o) => o as i128,
            SeekFrom::End(o) => self.logical as i128 + o as i128,
            SeekFrom::Current(o) => self.pos as i128 + o as i128,
        };
        if new < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "seek before start"));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn encode(data: &[u8]) -> Vec<u8> {
        let mut w = EccWriter::new(Vec::new());
        w.write_all(data).unwrap();
        w.finish().unwrap()
    }

    fn sample(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 + 7) as u8).collect()
    }

    #[test]
    fn roundtrip_sizes() {
        for n in [0, 1, 127, 128, 129, (1 << 20) + 3] {
            let src = sample(n);
            let enc = encode(&src);
            assert_eq!(enc.len() as u64, encoded_len(n as u64), "size {n}");
            let mut r = EccReader::new(Cursor::new(&enc), enc.len() as u64).unwrap();
            let mut back = Vec::new();
            r.read_to_end(&mut back).unwrap();
            assert_eq!(back, src, "size {n}");
            assert_eq!(r.repaired(), 0);
        }
    }

    #[test]
    fn repairs_four_bytes_per_block() {
        let src = sample(1000);
        let mut enc = encode(&src);
        for i in [0, 9, 50, 130] {
            enc[i] ^= 0x5a;
        }
        let last = enc.len() - 1;
        for i in [last, last - 3, last - 20, last - 40] {
            enc[i] ^= 0xa5;
        }
        let mut r = EccReader::new(Cursor::new(&enc), enc.len() as u64).unwrap();
        let mut back = Vec::new();
        r.read_to_end(&mut back).unwrap();
        assert_eq!(back, src);
        assert_eq!(r.repaired(), 8);
    }

    #[test]
    fn five_bytes_fail() {
        let src = sample(300);
        let mut enc = encode(&src);
        for i in [1, 2, 3, 4, 5] {
            enc[i] ^= 0xff;
        }
        let mut r = EccReader::new(Cursor::new(&enc), enc.len() as u64).unwrap();
        let mut back = Vec::new();
        // Too much damage either fails or decodes to something else; never the original silently.
        match r.read_to_end(&mut back) {
            Err(_) => {}
            Ok(_) => assert_ne!(back, src),
        }
    }

    #[test]
    fn seek_reads_middle() {
        let src = sample(5000);
        let enc = encode(&src);
        let mut r = EccReader::new(Cursor::new(&enc), enc.len() as u64).unwrap();
        r.seek(SeekFrom::Start(1000)).unwrap();
        let mut got = vec![0u8; 300];
        r.read_exact(&mut got).unwrap();
        assert_eq!(got, src[1000..1300]);
    }

    #[test]
    fn impossible_length_rejected() {
        assert!(EccReader::new(Cursor::new(vec![0u8; 5]), 5).is_err());
    }
}
