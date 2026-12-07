#![forbid(unsafe_code)]

//! Pure-Rust reader for DATASUS `.dbc` files (DBF v3 header + 4-byte CRC32 +
//! PKWARE Data Compression Library `implode` stream, decoded via Mark Adler's `blast` algorithm).

use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;
const MAX_BITS: usize = 13;

/// PKWARE DCL canonical Huffman bit-length specs (run-length encoded).
const LIT_LEN_RLE: &[u8] = &[
    11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8, 9, 7, 6, 7, 8, 7, 6, 55,
    8, 23, 24, 12, 11, 7, 9, 11, 12, 6, 7, 22, 5, 7, 24, 6, 11, 9, 6, 7, 22, 7, 11, 38, 7, 9, 8, 25,
    11, 8, 11, 9, 12, 8, 12, 5, 38, 5, 38, 5, 11, 7, 5, 6, 21, 6, 10, 53, 8, 7, 24, 10, 27, 44, 253,
    253, 253, 252, 252, 252, 13, 12, 45, 12, 45, 12, 61, 12, 45, 44, 173,
];
const LEN_LEN_RLE: &[u8] = &[2, 35, 36, 53, 38, 23];
const DIST_LEN_RLE: &[u8] = &[2, 20, 53, 230, 247, 151, 248];

const LENGTH_BASE: [usize; 16] = [3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264];
const LENGTH_EXTRA: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

struct HuffmanTable {
    count: [u16; MAX_BITS + 1],
    symbol: Vec<u16>,
}

impl HuffmanTable {
    fn from_rle(spec: &[u8], num_syms: usize) -> Self {
        let mut lengths = Vec::with_capacity(num_syms);
        for &b in spec {
            let run_len = usize::from(b >> 4) + 1;
            let bit_len = b & 0x0F;
            lengths.extend(std::iter::repeat_n(bit_len, run_len));
        }
        debug_assert_eq!(lengths.len(), num_syms);

        let mut count = [0_u16; MAX_BITS + 1];
        for &len in &lengths {
            count[usize::from(len)] += 1;
        }
        let mut offs = [0_usize; MAX_BITS + 1];
        for len in 1..MAX_BITS {
            offs[len + 1] = offs[len] + usize::from(count[len]);
        }
        let mut symbol = vec![0_u16; num_syms];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let idx = usize::from(len);
                symbol[offs[idx]] = sym as u16;
                offs[idx] += 1;
            }
        }
        Self { count, symbol }
    }
}

struct BitReader<'a> {
    src: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_cnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn read_bits(&mut self, need: u8) -> Result<usize, String> {
        while self.bit_cnt < need {
            let &byte = self
                .src
                .get(self.pos)
                .ok_or_else(|| String::from("Unexpected EOF inside PKWARE DCL stream"))?;
            self.pos += 1;
            self.bit_buf |= u32::from(byte) << self.bit_cnt;
            self.bit_cnt += 8;
        }
        let val = (self.bit_buf & ((1_u32 << need) - 1)) as usize;
        self.bit_buf >>= need;
        self.bit_cnt -= need;
        Ok(val)
    }

    #[inline]
    fn decode(&mut self, table: &HuffmanTable) -> Result<usize, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        let mut len: usize = 1;
        let mut bit_buf = self.bit_buf;
        let mut bit_cnt = self.bit_cnt;

        loop {
            while bit_cnt > 0 {
                if len > MAX_BITS {
                    return Err(String::from("Invalid Huffman code length in DCL stream"));
                }
                code |= ((bit_buf & 1) as i32) ^ 1;
                bit_buf >>= 1;
                bit_cnt -= 1;
                let cnt = i32::from(table.count[len]);
                if code - cnt < first {
                    self.bit_buf = bit_buf;
                    self.bit_cnt = bit_cnt;
                    let sym_idx = (index + (code - first)) as usize;
                    return table
                        .symbol
                        .get(sym_idx)
                        .map(|&s| usize::from(s))
                        .ok_or_else(|| String::from("Huffman symbol out of range in DCL stream"));
                }
                index += cnt;
                first += cnt;
                first <<= 1;
                code <<= 1;
                len += 1;
            }
            let &byte = self
                .src
                .get(self.pos)
                .ok_or_else(|| String::from("Unexpected EOF decoding Huffman symbol in DCL"))?;
            self.pos += 1;
            bit_buf = u32::from(byte);
            bit_cnt = 8;
        }
    }
}

/// Decompresses a PKWARE Data Compression Library (`implode`) byte stream.
pub fn decompress_pkware_dcl(input: &[u8]) -> Result<Vec<u8>, String> {
    if input.len() < 2 {
        return Err(String::from("PKWARE DCL payload too short"));
    }
    let lit = input[0];
    if lit > 1 {
        return Err(format!("Unsupported PKWARE DCL literal flag: {lit}"));
    }
    let dict = input[1];
    if !(4..=6).contains(&dict) {
        return Err(format!("Unsupported PKWARE DCL dictionary size code: {dict}"));
    }

    let lit_table = (lit == 1).then(|| HuffmanTable::from_rle(LIT_LEN_RLE, 256));
    let len_table = HuffmanTable::from_rle(LEN_LEN_RLE, 16);
    let dist_table = HuffmanTable::from_rle(DIST_LEN_RLE, 64);

    let mut reader = BitReader::new(&input[2..]);
    let mut out = Vec::new();

    loop {
        if reader.read_bits(1)? != 0 {
            let sym = reader.decode(&len_table)?;
            let length = LENGTH_BASE[sym] + reader.read_bits(LENGTH_EXTRA[sym])?;
            if length == 519 {
                break;
            }
            let dist_extra = if length == 2 { 2 } else { dict };
            let dist = (reader.decode(&dist_table)? << dist_extra) + reader.read_bits(dist_extra)? + 1;
            if dist > out.len() {
                return Err(format!(
                    "Invalid DCL back-reference distance {dist} > output len {}",
                    out.len()
                ));
            }
            if out.len().saturating_add(length) > MAX_DECOMPRESSED_BYTES {
                return Err(String::from("PKWARE DCL stream exceeds maximum allowed output size"));
            }
            for _ in 0..length {
                let b = out[out.len() - dist];
                out.push(b);
            }
        } else {
            let byte = if let Some(ref table) = lit_table {
                reader.decode(table)? as u8
            } else {
                reader.read_bits(8)? as u8
            };
            if out.len() >= MAX_DECOMPRESSED_BYTES {
                return Err(String::from("PKWARE DCL stream exceeds maximum allowed output size"));
            }
            out.push(byte);
        }
    }

    Ok(out)
}

/// Field descriptor extracted from a DBF v3 header.
#[derive(Debug, Clone)]
pub struct DbfField {
    pub name: String,
    pub field_type: u8,
    pub offset: usize,
    pub len: usize,
}

/// Decoded DATASUS `.dbc` table (fixed-width DBF records in memory).
#[derive(Debug, Clone)]
pub struct DbcTable {
    pub record_count: usize,
    pub record_len: usize,
    pub fields: Vec<DbfField>,
    pub data: Vec<u8>,
}

impl DbcTable {
    /// Looks up a field descriptor case-insensitively.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&DbfField> {
        self.fields
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
    }

    /// Returns whether record `rec_idx` is active (not marked deleted with `*`) and in bounds.
    #[must_use]
    pub fn is_record_active(&self, rec_idx: usize) -> bool {
        let start = rec_idx * self.record_len;
        self.data
            .get(start)
            .is_some_and(|&flag| flag != b'*')
            && start + self.record_len <= self.data.len()
    }

    /// Extracts a trimmed UTF-8/ASCII-lossy string slice for `(rec_idx, field)`.
    #[must_use]
    pub fn record_field_trimmed(&self, rec_idx: usize, field: &DbfField) -> String {
        let start = rec_idx * self.record_len + field.offset;
        let end = start + field.len;
        let Some(slice) = self.data.get(start..end) else {
            return String::new();
        };
        let end_non_nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..end_non_nul])
            .trim()
            .to_owned()
    }
}

/// Lightweight validation of a cached DATASUS `.dbc` file header before reusing it.
#[must_use]
pub fn is_valid_dbc_file(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    let file_len = meta.len() as usize;
    if file_len < 64 {
        return false;
    }
    let mut hdr = [0_u8; 32];
    if file.read_exact(&mut hdr).is_err() {
        return false;
    }
    let version = hdr[0] & 0x07;
    let hlen = usize::from(u16::from_le_bytes([hdr[8], hdr[9]]));
    let rlen = usize::from(u16::from_le_bytes([hdr[10], hdr[11]]));
    version == 0x03 && hlen >= 34 && rlen > 0 && file_len > hlen + 6
}

/// Decodes a DATASUS `.dbc` byte buffer into its DBF schema and uncompressed record buffer.
pub fn read_dbc_bytes(raw: &[u8]) -> Result<DbcTable, String> {
    if raw.len() < 36 {
        return Err(String::from("DATASUS .dbc payload too small for DBF header"));
    }
    let nrec = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let hlen = usize::from(u16::from_le_bytes([raw[8], raw[9]]));
    let rlen = usize::from(u16::from_le_bytes([raw[10], raw[11]]));
    if hlen < 34 || rlen == 0 || raw.len() < hlen + 6 {
        return Err(format!(
            "Invalid DBF header in .dbc (hlen={hlen}, rlen={rlen}, len={})",
            raw.len()
        ));
    }

    let mut fields = Vec::new();
    let mut pos = 32_usize;
    let mut field_offset = 1_usize; // byte 0 of each record is the deletion flag
    while pos + 32 <= hlen {
        if raw[pos] == 0x0D {
            break;
        }
        let name_end = raw[pos..pos + 11]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(11);
        let name = String::from_utf8_lossy(&raw[pos..pos + name_end])
            .trim()
            .to_owned();
        let field_type = raw[pos + 11];
        let flen = usize::from(raw[pos + 16]);
        if !name.is_empty() && flen > 0 {
            fields.push(DbfField {
                name,
                field_type,
                offset: field_offset,
                len: flen,
            });
        }
        field_offset += flen;
        pos += 32;
    }

    if nrec == 0 {
        return Ok(DbcTable {
            record_count: 0,
            record_len: rlen,
            fields,
            data: Vec::new(),
        });
    }

    // Standard DATASUS .dbc appends a 4-byte CRC32 immediately after `hlen` before the DCL stream.
    let dcl_start = hlen + 4;
    let data = decompress_pkware_dcl(&raw[dcl_start..]).or_else(|first_err| {
        // Fallback if a minimal fixture/writer omits the 4-byte CRC gap.
        if raw.len() > hlen + 2 && raw[hlen] <= 1 && (4..=6).contains(&raw[hlen + 1]) {
            decompress_pkware_dcl(&raw[hlen..])
        } else {
            Err(first_err)
        }
    })?;

    let usable_records = (data.len() / rlen).min(nrec);
    Ok(DbcTable {
        record_count: usable_records,
        record_len: rlen,
        fields,
        data,
    })
}

/// Reads and decodes a DATASUS `.dbc` file from disk.
pub fn read_dbc_file(path: &Path) -> Result<DbcTable, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("Failed to read .dbc file {}: {e}", path.display()))?;
    read_dbc_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper to pack uncoded literals (`lit=0, dict=6`) + optional back-references into DCL stream.
    fn encode_dcl_uncoded_literals(bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![0_u8, 6_u8]; // lit = 0 (uncoded), dict = 6 (4096)
        let mut bit_buf: u64 = 0;
        let mut bit_cnt: u8 = 0;
        let mut push_bits = |val: u64, n: u8| {
            bit_buf |= val << bit_cnt;
            bit_cnt += n;
            while bit_cnt >= 8 {
                out.push((bit_buf & 0xFF) as u8);
                bit_buf >>= 8;
                bit_cnt -= 8;
            }
        };
        for &b in bytes {
            push_bits(0, 1); // literal flag = 0
            push_bits(u64::from(b), 8);
        }
        // End-of-stream: copy flag = 1, length symbol 15 -> 7 inverted bits (0x01 in raw -> inverted 0x7E -> sym 15, extra 8 bits = 0xFF => 264 + 255 = 519)
        push_bits(1, 1);
        // Symbol 15 has length 7, canonical code = 1111110 (since cnts: len2:1(00), len3:3(010,011,100), len4:3(1010..1100), len5:4(11010..11101), len6:3(111100..111110), len7:2(1111110,1111111))
        // Note: first 15th symbol is 1111110 (MSB->LSB), inverted bits -> 0000001 sent LSB-first => byte bits: 0,0,0,0,0,0,1 = 0b1000000 = 0x40
        // Wait: sym 14 is 1111110 (MSB first), sym 15 is 1111111 (MSB first)!
        // Let's check: count=[0,0,1,3,3,4,3,2], sum=16, last code (sym 15) is 0b1111111 -> inverted 7 bits = 0!
        push_bits(0, 7);
        push_bits(0xFF, 8);
        if bit_cnt > 0 {
            out.push((bit_buf & 0xFF) as u8);
        }
        out
    }

    #[test]
    fn roundtrips_synthetic_dbf_dbc_stream() {
        let row1 = b" 261160260960103";
        let row2 = b" 261160261160102";
        let mut records = Vec::new();
        records.extend_from_slice(row1);
        records.extend_from_slice(row2);

        let dcl = encode_dcl_uncoded_literals(&records);
        let mut raw = vec![0_u8; 32];
        let hlen: u16 = 32 + 32 * 4 + 1;
        let rlen: u16 = 16;
        raw[0] = 0x03;
        raw[4..8].copy_from_slice(&2_u32.to_le_bytes());
        raw[8..10].copy_from_slice(&hlen.to_le_bytes());
        raw[10..12].copy_from_slice(&rlen.to_le_bytes());

        let add_field = |buf: &mut Vec<u8>, name: &[u8], ftype: u8, flen: u8| {
            let mut desc = [0_u8; 32];
            desc[..name.len()].copy_from_slice(name);
            desc[11] = ftype;
            desc[16] = flen;
            buf.extend_from_slice(&desc);
        };
        add_field(&mut raw, b"MUNIC_RES", b'C', 6);
        add_field(&mut raw, b"MUNIC_MOV", b'C', 6);
        add_field(&mut raw, b"IDENT", b'C', 1);
        add_field(&mut raw, b"COMPLEX", b'C', 2);
        raw.push(0x0D);
        // 4-byte CRC32 placeholder
        raw.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        raw.extend_from_slice(&dcl);

        let tbl = read_dbc_bytes(&raw).expect("decode synthetic dbc");
        assert_eq!(tbl.record_count, 2);
        assert_eq!(tbl.record_len, 16);
        let f_res = tbl.field("MUNIC_RES").unwrap();
        let f_mov = tbl.field("MUNIC_MOV").unwrap();
        let f_cpx = tbl.field("COMPLEX").unwrap();
        assert!(tbl.is_record_active(0));
        assert_eq!(tbl.record_field_trimmed(0, f_res), "261160");
        assert_eq!(tbl.record_field_trimmed(0, f_mov), "260960");
        assert_eq!(tbl.record_field_trimmed(0, f_cpx), "03");
        assert_eq!(tbl.record_field_trimmed(1, f_mov), "261160");
    }

    #[test]
    fn rejects_invalid_dcl_headers() {
        assert!(decompress_pkware_dcl(&[0]).is_err());
        assert!(decompress_pkware_dcl(&[2, 6]).is_err());
        assert!(decompress_pkware_dcl(&[0, 3]).is_err());
    }
}
