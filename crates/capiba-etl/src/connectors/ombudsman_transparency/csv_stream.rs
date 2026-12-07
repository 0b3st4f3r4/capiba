//! Streaming CSV record reader supporting UTF-16LE (BOM `\xFF\xFE`) and UTF-8/CP1252.

use std::io::Read;

use capiba_store::error::{StoreError, StoreResult};

enum TextEncoding {
    Undecided,
    Utf16Le,
    Utf8OrCp1252,
}

fn decode_cp1252_byte(b: u8) -> char {
    const CP1252_EXTRA: [char; 32] = [
        '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
        '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
    ];
    if (0x80..=0x9F).contains(&b) {
        CP1252_EXTRA[(b - 0x80) as usize]
    } else {
        b as char
    }
}

/// Streaming CSV reader compatible with UTF-16LE (CGU Fala.BR LAI default) and UTF-8/CP1252,
/// preserving `\r`/`\n` and multi-byte sequences across read chunk boundaries and handling
/// quoted multiline fields without loading the entire CSV into memory.
pub(super) struct StreamingCsvRecordReader<R: Read> {
    reader: R,
    encoding: TextEncoding,
    pending_bytes: Vec<u8>,
    char_buf: Vec<char>,
    char_pos: usize,
    eof: bool,
    delim: Option<char>,
}

impl<R: Read> StreamingCsvRecordReader<R> {
    pub(super) fn new(reader: R) -> Self {
        Self {
            reader,
            encoding: TextEncoding::Undecided,
            pending_bytes: Vec::new(),
            char_buf: Vec::new(),
            char_pos: 0,
            eof: false,
            delim: None,
        }
    }

    fn push_filtered_str(&mut self, s: &str) {
        for c in s.chars() {
            if c != '\u{FEFF}' && c != '\0' {
                self.char_buf.push(c);
            }
        }
    }

    fn decode_utf8_or_cp1252_chunk(&mut self, data: &[u8], at_eof: bool) {
        let mut pos = 0_usize;
        while pos < data.len() {
            match std::str::from_utf8(&data[pos..]) {
                Ok(valid) => {
                    self.push_filtered_str(valid);
                    pos = data.len();
                }
                Err(err) => {
                    let valid_end = pos + err.valid_up_to();
                    if valid_end > pos
                        && let Ok(valid) = std::str::from_utf8(&data[pos..valid_end])
                    {
                        self.push_filtered_str(valid);
                    }
                    match err.error_len() {
                        None if !at_eof => {
                            // Incomplete UTF-8 sequence at chunk end; preserve for next read.
                            self.pending_bytes.extend_from_slice(&data[valid_end..]);
                            break;
                        }
                        Some(bad_len) => {
                            for &b in &data[valid_end..valid_end + bad_len] {
                                let c = decode_cp1252_byte(b);
                                if c != '\0' {
                                    self.char_buf.push(c);
                                }
                            }
                            pos = valid_end + bad_len;
                        }
                        None => {
                            for &b in &data[valid_end..] {
                                let c = decode_cp1252_byte(b);
                                if c != '\0' {
                                    self.char_buf.push(c);
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    fn refill_chars(&mut self) -> StoreResult<bool> {
        self.char_buf.clear();
        self.char_pos = 0;

        let mut combined = std::mem::take(&mut self.pending_bytes);
        let mut raw = [0_u8; 64 * 1024];
        loop {
            let n = self.reader.read(&mut raw).map_err(|e| {
                StoreError::BadRequest(format!("Erro ao ler stream CSV Fala.BR LAI: {e}"))
            })?;
            if n == 0 {
                self.eof = true;
                break;
            }
            combined.extend_from_slice(&raw[..n]);
            // Wait for at least 4 bytes before deciding UTF-16LE vs UTF-8/CP1252.
            if !matches!(self.encoding, TextEncoding::Undecided) || combined.len() >= 4 {
                break;
            }
        }

        if combined.is_empty() {
            return Ok(false);
        }

        let mut slice = combined.as_slice();
        if matches!(self.encoding, TextEncoding::Undecided) {
            if slice.len() >= 2 && slice[0] == 0xFF && slice[1] == 0xFE {
                self.encoding = TextEncoding::Utf16Le;
                slice = &slice[2..];
            } else if slice.len() >= 4 && slice[1] == 0 && slice[3] == 0 {
                self.encoding = TextEncoding::Utf16Le;
            } else {
                self.encoding = TextEncoding::Utf8OrCp1252;
                if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
                    slice = &slice[3..];
                }
            }
        }

        match self.encoding {
            TextEncoding::Utf16Le => {
                let even_len = (slice.len() / 2) * 2;
                if !self.eof && even_len < slice.len() {
                    self.pending_bytes.extend_from_slice(&slice[even_len..]);
                }
                let (pairs, _) = slice[..even_len].as_chunks::<2>();
                let units = pairs.iter().map(|c| u16::from_le_bytes(*c));
                for ch in char::decode_utf16(units) {
                    let c = ch.unwrap_or('\u{FFFD}');
                    if c != '\u{FEFF}' && c != '\0' {
                        self.char_buf.push(c);
                    }
                }
            }
            TextEncoding::Utf8OrCp1252 | TextEncoding::Undecided => {
                self.decode_utf8_or_cp1252_chunk(slice, self.eof);
            }
        }
        Ok(!self.char_buf.is_empty() || !self.eof)
    }

    fn next_char(&mut self) -> StoreResult<Option<char>> {
        while self.char_pos >= self.char_buf.len() {
            if self.eof || !self.refill_chars()? {
                return Ok(None);
            }
        }
        let c = self.char_buf[self.char_pos];
        self.char_pos += 1;
        Ok(Some(c))
    }

    fn peek_char(&mut self) -> StoreResult<Option<char>> {
        while self.char_pos >= self.char_buf.len() {
            if self.eof || !self.refill_chars()? {
                return Ok(None);
            }
        }
        Ok(Some(self.char_buf[self.char_pos]))
    }

    pub(super) fn next_record(&mut self) -> StoreResult<Option<Vec<String>>> {
        let mut fields = Vec::new();
        let mut cur = String::new();
        let mut in_quotes = false;
        let mut any_char = false;

        loop {
            let Some(ch) = self.next_char()? else {
                if !any_char {
                    return Ok(None);
                }
                fields.push(cur);
                return Ok(Some(fields));
            };
            any_char = true;

            if in_quotes {
                if ch == '"' {
                    if self.peek_char()? == Some('"') {
                        let _ = self.next_char()?;
                        cur.push('"');
                    } else {
                        in_quotes = false;
                    }
                } else {
                    cur.push(ch);
                }
                continue;
            }

            if ch == '"' && cur.is_empty() {
                in_quotes = true;
                continue;
            }
            if ch == '\r' {
                if self.peek_char()? == Some('\n') {
                    let _ = self.next_char()?;
                }
                if fields.is_empty() && cur.trim().is_empty() {
                    any_char = false;
                    cur.clear();
                    continue;
                }
                fields.push(cur);
                return Ok(Some(fields));
            }
            if ch == '\n' {
                if fields.is_empty() && cur.trim().is_empty() {
                    any_char = false;
                    cur.clear();
                    continue;
                }
                fields.push(cur);
                return Ok(Some(fields));
            }
            if let Some(d) = self.delim {
                if ch == d {
                    fields.push(std::mem::take(&mut cur));
                    continue;
                }
            } else if ch == ';' || ch == ',' {
                self.delim = Some(ch);
                fields.push(std::mem::take(&mut cur));
                continue;
            }
            cur.push(ch);
        }
    }
}
