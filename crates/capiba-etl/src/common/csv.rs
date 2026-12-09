//! Decodificação UTF-8 / Windows-1252 / Latin-1, parsing RFC-4180 de CSV/ZIP,
//! sanitização HTML e normalização de campos brasileiros (CNPJ, coordenadas, floats).

use std::fs::{self, File};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;

/// Tabela padrão Windows-1252 para o intervalo 0x80..=0x9F (superset de ISO-8859-1).
const CP1252_EXTRA: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

fn cp1252_byte_to_char(b: u8) -> char {
    if (0x80..=0x9F).contains(&b) {
        CP1252_EXTRA[(b - 0x80) as usize]
    } else {
        b as char
    }
}

fn char_to_cp1252_byte(c: char) -> Option<u8> {
    let code = c as u32;
    if code <= 0x7F || (0xA0..=0xFF).contains(&code) {
        return Some(code as u8);
    }
    CP1252_EXTRA
        .iter()
        .position(|&extra| extra == c)
        .map(|idx| 0x80 + idx as u8)
}

/// Repara mojibake clássico de UTF-8 decodificado previamente como Windows-1252/Latin-1 e
/// regravado como UTF-8 (ex.: `"SÃ£o Paulo — EducaÃ§Ã£o"` -> `"São Paulo — Educação"`),
/// operando por sequência UTF-8 para não corromper pontuação UTF-8 legítima na mesma linha.
fn repair_double_encoded_utf8_mojibake(s: &str) -> String {
    if !s.chars().any(|c| c as u32 >= 0x80) {
        return s.to_owned();
    }
    let mut cur = s.to_owned();
    for _ in 0..2 {
        let chars: Vec<char> = cur.chars().collect();
        let mut out = String::with_capacity(cur.len());
        let mut i = 0_usize;
        let mut changed = false;
        while i < chars.len() {
            if let Some(b0) = char_to_cp1252_byte(chars[i]) {
                let seq_len = match b0 {
                    0xC2..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF4 => 4,
                    _ => 0,
                };
                if seq_len >= 2 && i + seq_len <= chars.len() {
                    let mut buf = [0_u8; 4];
                    buf[0] = b0;
                    let mut all_cp1252 = true;
                    for k in 1..seq_len {
                        match char_to_cp1252_byte(chars[i + k]) {
                            Some(bk) if (0x80..=0xBF).contains(&bk) => buf[k] = bk,
                            _ => {
                                all_cp1252 = false;
                                break;
                            }
                        }
                    }
                    if all_cp1252 && let Ok(decoded) = std::str::from_utf8(&buf[..seq_len]) {
                        out.push_str(decoded);
                        i += seq_len;
                        changed = true;
                        continue;
                    }
                }
            }
            out.push(chars[i]);
            i += 1;
        }
        cur = out;
        if !changed {
            break;
        }
    }
    cur
}

/// Decodifica bytes em UTF-8 (incluindo UTF-16 BOM e reparo de mojibake UTF-8/CP1252)
/// ou Windows-1252/ISO-8859-1 sem perda silenciosa de acentos PT-BR.
pub fn decode_latin1_or_utf8(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) && (bytes.len() - 2).is_multiple_of(2) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) && (bytes.len() - 2).is_multiple_of(2) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        let clean = s.strip_prefix('\u{FEFF}').unwrap_or(s);
        return repair_double_encoded_utf8_mojibake(clean);
    }
    let decoded: String = bytes.iter().map(|&b| cp1252_byte_to_char(b)).collect();
    decoded
        .strip_prefix('\u{FEFF}')
        .map(str::to_owned)
        .unwrap_or(decoded)
}

/// Decodifica bytes de linha CSV em UTF-8 ou Windows-1252/Latin-1 (sem perda de acentos PT-BR),
/// removendo `\r`/`\n` finais.
pub fn decode_cp1252_line(bytes: &[u8]) -> String {
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
    decode_latin1_or_utf8(trimmed)
}

/// Parser RFC-4180 para linhas CSV com delimitador arbitrário (`;` ou `,`) e aspas escapadas `""`.
pub fn parse_delimited_line(line: &str, delim: char) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            if in_quotes && chars.peek() == Some(&'"') {
                cur.push('"');
                chars.next();
            } else {
                in_quotes = !in_quotes;
            }
        } else if c == delim && !in_quotes {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    fields.push(cur);
    fields
}

pub fn parse_csv_line_semicolon(line: &str) -> Vec<String> {
    parse_delimited_line(line, ';')
}

pub fn detect_csv_delimiter(header_line: &str) -> char {
    let semis = header_line.matches(';').count();
    let commas = header_line.matches(',').count();
    if semis >= commas && semis > 0 {
        ';'
    } else {
        ','
    }
}

pub fn normalize_header_key(raw: &str) -> String {
    let pre = raw
        .trim()
        .trim_start_matches('\u{feff}')
        .replace(['_', '-'], " ");
    normalize_pt_ascii(&pre).replace(' ', "_")
}

pub fn is_valid_zip_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if meta.len() < 22 {
        return false;
    }
    let Ok(file) = File::open(path) else {
        return false;
    };
    match crate::common::zip::open_zip_archive(file, "validate") {
        Ok(archive) => !archive.is_empty(),
        Err(_) => false,
    }
}

pub fn digits_only(raw: &str) -> String {
    raw.chars().filter(char::is_ascii_digit).collect()
}

pub fn normalize_cnpj_digits(raw: &str) -> Option<String> {
    let digits = digits_only(raw);
    if digits.len() == 14 {
        Some(digits)
    } else if digits.len() >= 11 && digits.len() < 14 {
        // Mapa das OSCs API ocasionalmente omite zeros à esquerda do CNPJ
        Some(format!("{digits:0>14}"))
    } else {
        None
    }
}

pub fn parse_br_float(raw: &str) -> Option<f64> {
    let cleaned = raw.trim().replace(',', ".");
    if cleaned.is_empty() {
        return None;
    }
    cleaned.parse::<f64>().ok().filter(|v| v.is_finite())
}

pub fn parse_brazil_coords(
    lat_raw: Option<&str>,
    lon_raw: Option<&str>,
) -> (Option<f64>, Option<f64>) {
    let Some(lat) = lat_raw.and_then(parse_br_float) else {
        return (None, None);
    };
    let Some(lon) = lon_raw.and_then(parse_br_float) else {
        return (None, None);
    };
    if (-34.5..=6.0).contains(&lat) && (-74.5..=-32.0).contains(&lon) {
        (Some(lat), Some(lon))
    } else {
        (None, None)
    }
}

pub fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';')
            && semi <= 12
        {
            let ent = &after[..semi];
            let decoded = if let Some(hex_str) = ent
                .strip_prefix("#x")
                .or_else(|| ent.strip_prefix("#X"))
            {
                u32::from_str_radix(hex_str, 16)
                    .ok()
                    .and_then(char::from_u32)
            } else if let Some(dec_str) = ent.strip_prefix('#') {
                dec_str.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                match ent {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    "ordm" => Some('º'),
                    "ordf" => Some('ª'),
                    "aacute" => Some('á'),
                    "Aacute" => Some('Á'),
                    "agrave" => Some('à'),
                    "Agrave" => Some('À'),
                    "acirc" => Some('â'),
                    "Acirc" => Some('Â'),
                    "atilde" => Some('ã'),
                    "Atilde" => Some('Ã'),
                    "eacute" => Some('é'),
                    "Eacute" => Some('É'),
                    "ecirc" => Some('ê'),
                    "Ecirc" => Some('Ê'),
                    "iacute" => Some('í'),
                    "Iacute" => Some('Í'),
                    "oacute" => Some('ó'),
                    "Oacute" => Some('Ó'),
                    "ocirc" => Some('ô'),
                    "Ocirc" => Some('Ô'),
                    "otilde" => Some('õ'),
                    "Otilde" => Some('Õ'),
                    "uacute" => Some('ú'),
                    "Uacute" => Some('Ú'),
                    "uuml" => Some('ü'),
                    "Uuml" => Some('Ü'),
                    "ccedil" => Some('ç'),
                    "Ccedil" => Some('Ç'),
                    _ => None,
                }
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

pub fn strip_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => {
                in_tag = false;
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    let decoded = decode_html_entities(&out);
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf8_cp1252_latin1_and_repairs_mojibake() {
        assert_eq!(decode_latin1_or_utf8("São Paulo".as_bytes()), "São Paulo");
        assert_eq!(
            decode_latin1_or_utf8("\u{FEFF}Educação".as_bytes()),
            "Educação"
        );
        // Windows-1252 puro (0xE7='ç', 0xE3='ã', 0x96='–' em CP1252_EXTRA)
        let cp1252_bytes = [
            b'E', b'd', b'u', b'c', b'a', 0xE7, 0xE3, b'o', b' ', 0x96, b' ', b'2', b'0', b'2',
            b'4',
        ];
        assert_eq!(decode_latin1_or_utf8(&cp1252_bytes), "Educação – 2024");
        // Mojibake duplo (UTF-8 interpretado como Latin1/CP1252 e re-codificado em UTF-8)
        assert_eq!(
            decode_latin1_or_utf8("SÃ£o Paulo — EducaÃ§Ã£o".as_bytes()),
            "São Paulo — Educação"
        );
        assert_eq!(
            decode_cp1252_line(b"Munic\xEDpio;Sa\xFAde\r\n"),
            "Município;Saúde"
        );
    }
}
