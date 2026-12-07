//! Leitor puro-Rust de planilhas `.xlsx` (`#![forbid(unsafe_code)]`, zero deps extras)
//! usando `zip` + parser XML determinístico de `xl/sharedStrings.xml` e `xl/worksheets/sheet*.xml`.

use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek};
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};

fn unescape_xml(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn extract_attr<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let pat_dq = format!("{name}=\"");
    if let Some(idx) = attrs.find(&pat_dq) {
        let rest = &attrs[idx + pat_dq.len()..];
        if let Some(end) = rest.find('"') {
            return Some(&rest[..end]);
        }
    }
    let pat_sq = format!("{name}='");
    if let Some(idx) = attrs.find(&pat_sq) {
        let rest = &attrs[idx + pat_sq.len()..];
        if let Some(end) = rest.find('\'') {
            return Some(&rest[..end]);
        }
    }
    None
}

fn col_ref_to_index(cell_ref: &str) -> Option<usize> {
    let mut col: usize = 0;
    let mut saw_alpha = false;
    for b in cell_ref.bytes() {
        if b.is_ascii_alphabetic() {
            saw_alpha = true;
            let upper = b.to_ascii_uppercase();
            col = col * 26 + usize::from(upper - b'A') + 1;
        } else {
            break;
        }
    }
    saw_alpha.then(|| col.saturating_sub(1))
}

fn extract_all_t_segments(xml_slice: &str) -> String {
    let mut out = String::new();
    let mut pos = 0;
    while let Some(rel) = xml_slice[pos..].find("<t") {
        let tag_start = pos + rel;
        let after_t = &xml_slice[tag_start + 2..];
        let valid_next = after_t
            .chars()
            .next()
            .is_some_and(|c| c == '>' || c.is_ascii_whitespace());
        if !valid_next {
            pos = tag_start + 2;
            continue;
        }
        let Some(gt_rel) = xml_slice[tag_start..].find('>') else {
            break;
        };
        let tag_open = &xml_slice[tag_start..tag_start + gt_rel + 1];
        if tag_open.ends_with("/>") {
            pos = tag_start + gt_rel + 1;
            continue;
        }
        let text_start = tag_start + gt_rel + 1;
        let Some(close_rel) = xml_slice[text_start..].find("</t>") else {
            break;
        };
        out.push_str(&unescape_xml(&xml_slice[text_start..text_start + close_rel]));
        pos = text_start + close_rel + 4;
    }
    out
}

fn parse_shared_strings(xml: &str) -> Vec<String> {
    let mut strings = Vec::new();
    let mut pos = 0;
    while let Some(rel) = xml[pos..].find("<si") {
        let start = pos + rel;
        let after = &xml[start + 3..];
        if !after
            .chars()
            .next()
            .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
        {
            pos = start + 3;
            continue;
        }
        let Some(gt_rel) = xml[start..].find('>') else {
            break;
        };
        let body_start = start + gt_rel + 1;
        let Some(end_rel) = xml[body_start..].find("</si>") else {
            break;
        };
        let body = &xml[body_start..body_start + end_rel];
        strings.push(extract_all_t_segments(body));
        pos = body_start + end_rel + 5;
    }
    strings
}

fn extract_first_v(cell_body: &str) -> Option<String> {
    let start_rel = cell_body.find("<v>")?;
    let val_start = start_rel + 3;
    let end_rel = cell_body[val_start..].find("</v>")?;
    Some(unescape_xml(&cell_body[val_start..val_start + end_rel]))
}

fn parse_single_row_body(row_body: &str, shared_strings: &[String]) -> Vec<String> {
    let mut row_cells: Vec<String> = Vec::new();
    let mut cpos = 0;
    let mut fallback_col = 0_usize;
    while let Some(c_rel) = row_body[cpos..].find("<c") {
        let c_start = cpos + c_rel;
        let c_after = &row_body[c_start + 2..];
        if !c_after
            .chars()
            .next()
            .is_some_and(|ch| ch == '>' || ch.is_ascii_whitespace())
        {
            cpos = c_start + 2;
            continue;
        }
        let Some(c_gt_rel) = row_body[c_start..].find('>') else {
            break;
        };
        let open_tag = &row_body[c_start..c_start + c_gt_rel + 1];
        let c_type = extract_attr(open_tag, "t").unwrap_or("");
        let col_idx = extract_attr(open_tag, "r")
            .and_then(col_ref_to_index)
            .unwrap_or(fallback_col);
        fallback_col = col_idx + 1;

        if open_tag.ends_with("/>") {
            cpos = c_start + c_gt_rel + 1;
            continue;
        }
        let c_body_start = c_start + c_gt_rel + 1;
        let Some(c_end_rel) = row_body[c_body_start..].find("</c>") else {
            break;
        };
        let cell_body = &row_body[c_body_start..c_body_start + c_end_rel];
        cpos = c_body_start + c_end_rel + 4;

        let value = match c_type {
            "s" => extract_first_v(cell_body)
                .and_then(|idx_str| idx_str.trim().parse::<usize>().ok())
                .and_then(|idx| shared_strings.get(idx).cloned())
                .unwrap_or_default(),
            "inlineStr" => extract_all_t_segments(cell_body),
            _ => extract_first_v(cell_body).unwrap_or_default(),
        };

        if row_cells.len() <= col_idx {
            row_cells.resize(col_idx + 1, String::new());
        }
        row_cells[col_idx] = value.trim().to_owned();
    }
    row_cells
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

fn parse_worksheet_rows(sheet_xml: &str, shared_strings: &[String]) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut rpos = 0;
    while let Some(r_rel) = sheet_xml[rpos..].find("<row") {
        let row_start = rpos + r_rel;
        let after = &sheet_xml[row_start + 4..];
        if !after
            .chars()
            .next()
            .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
        {
            rpos = row_start + 4;
            continue;
        }
        let Some(gt_rel) = sheet_xml[row_start..].find('>') else {
            break;
        };
        if sheet_xml[row_start..row_start + gt_rel + 1].ends_with("/>") {
            rpos = row_start + gt_rel + 1;
            continue;
        }
        let body_start = row_start + gt_rel + 1;
        let Some(end_rel) = sheet_xml[body_start..].find("</row>") else {
            break;
        };
        let row_body = &sheet_xml[body_start..body_start + end_rel];
        rpos = body_start + end_rel + 6;

        let row_cells = parse_single_row_body(row_body, shared_strings);
        if row_cells.iter().any(|c| !c.is_empty()) {
            rows.push(row_cells);
        }
    }
    rows
}

fn find_first_sheet_name<R: Read + Seek>(archive: &mut zip::ZipArchive<R>) -> Option<String> {
    let mut sheet_names: Vec<String> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(file) = archive.by_index(i)
            && let Ok(name) = file.name().map(|n| n.into_owned())
            && name.starts_with("xl/worksheets/sheet")
            && name.ends_with(".xml")
        {
            sheet_names.push(name);
        }
    }
    sheet_names.sort();
    sheet_names.into_iter().next()
}

/// Lê as linhas da primeira planilha de um arquivo `.xlsx` em memória ou disco.
pub fn read_xlsx_rows_from_reader<R: Read + Seek>(reader: R) -> StoreResult<Vec<Vec<String>>> {
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| StoreError::BadRequest(format!("Arquivo XLSX/ZIP inválido: {e}")))?;

    let mut shared_strings = Vec::new();
    if let Ok(mut ss_file) = archive.by_name("xl/sharedStrings.xml") {
        let mut buf = String::new();
        ss_file
            .read_to_string(&mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler sharedStrings.xml: {e}")))?;
        shared_strings = parse_shared_strings(&buf);
    }

    let sheet_name = find_first_sheet_name(&mut archive)
        .ok_or_else(|| StoreError::BadRequest(String::from("Nenhuma planilha encontrada no XLSX.")))?;
    let mut sheet_file = archive
        .by_name(&sheet_name)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir {sheet_name}: {e}")))?;
    let mut sheet_xml = String::new();
    sheet_file
        .read_to_string(&mut sheet_xml)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler {sheet_name}: {e}")))?;

    Ok(parse_worksheet_rows(&sheet_xml, &shared_strings))
}

pub fn read_xlsx_rows_from_path(path: &Path) -> StoreResult<Vec<Vec<String>>> {
    let file = File::open(path).map_err(|e| {
        StoreError::BadRequest(format!("Falha ao abrir XLSX '{}': {e}", path.display()))
    })?;
    read_xlsx_rows_from_reader(file)
}

pub fn read_xlsx_rows_from_bytes(bytes: &[u8]) -> StoreResult<Vec<Vec<String>>> {
    read_xlsx_rows_from_reader(Cursor::new(bytes))
}

/// Faz leitura streaming em blocos de `64 KiB` da primeira planilha de um `.xlsx`
/// sem carregar todo o XML da planilha em RAM (baixo consumo para planilhas INEP).
pub fn stream_xlsx_first_sheet_rows<R: Read + Seek, F: FnMut(&[String])>(
    reader: R,
    mut on_row: F,
) -> StoreResult<usize> {
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| StoreError::BadRequest(format!("Arquivo XLSX/ZIP inválido: {e}")))?;

    let mut shared_strings = Vec::new();
    if let Ok(mut ss_file) = archive.by_name("xl/sharedStrings.xml") {
        let mut buf = String::new();
        ss_file
            .read_to_string(&mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler sharedStrings.xml: {e}")))?;
        shared_strings = parse_shared_strings(&buf);
    }

    let sheet_name = find_first_sheet_name(&mut archive)
        .ok_or_else(|| StoreError::BadRequest(String::from("Nenhuma planilha encontrada no XLSX.")))?;
    let sheet_file = archive
        .by_name(&sheet_name)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir {sheet_name}: {e}")))?;

    let mut br = BufReader::with_capacity(64 * 1024, sheet_file);
    let mut buf = Vec::<u8>::with_capacity(128 * 1024);
    let mut chunk = [0_u8; 64 * 1024];
    let mut emitted = 0_usize;
    let mut eof = false;

    loop {
        if !eof {
            let n = br
                .read(&mut chunk)
                .map_err(|e| StoreError::BadRequest(format!("Erro ao streamar {sheet_name}: {e}")))?;
            if n == 0 {
                eof = true;
            } else {
                buf.extend_from_slice(&chunk[..n]);
            }
        }

        let mut cursor = 0_usize;
        while let Some(r_rel) = find_subslice(&buf[cursor..], b"<row") {
            let row_start = cursor + r_rel;
            let Some(&next_b) = buf.get(row_start + 4) else {
                cursor = row_start;
                break;
            };
            if next_b != b'>' && !next_b.is_ascii_whitespace() {
                cursor = row_start + 4;
                continue;
            }
            let Some(gt_rel) = buf[row_start..].iter().position(|&b| b == b'>') else {
                cursor = row_start;
                break;
            };
            if gt_rel > 0 && buf[row_start + gt_rel - 1] == b'/' {
                cursor = row_start + gt_rel + 1;
                continue;
            }
            let body_start = row_start + gt_rel + 1;
            let Some(end_rel) = find_subslice(&buf[body_start..], b"</row>") else {
                cursor = row_start;
                break;
            };
            let body_end = body_start + end_rel;
            let row_body = String::from_utf8_lossy(&buf[body_start..body_end]);
            let cells = parse_single_row_body(&row_body, &shared_strings);
            if cells.iter().any(|c| !c.is_empty()) {
                on_row(&cells);
                emitted += 1;
            }
            cursor = body_end + 6;
        }

        if cursor > 0 {
            buf.drain(..cursor);
        } else if !eof && find_subslice(&buf, b"<row").is_none() && buf.len() > 8 {
            let keep_from = buf.len() - 4;
            buf.drain(..keep_from);
        }

        if eof {
            break;
        }
    }

    Ok(emitted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn parses_minimal_xlsx_shared_strings_and_numbers() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <si><t>Código Município Completo</t></si>
  <si><t>CAPAG</t></si>
  <si><t>A</t></si>
  <si><r><t>B</t></r><r><t>+</t></r></si>
</sst>"#
                    .as_bytes(),
            )
            .unwrap();

            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="4">
      <c r="A4" t="s"><v>0</v></c>
      <c r="C4" t="s"><v>1</v></c>
      <c r="D4" t="inlineStr"><is><t>Nota &amp; Risco</t></is></c>
    </row>
    <row r="5">
      <c r="A5"><v>2611606</v></c>
      <c r="C5" t="s"><v>2</v></c>
      <c r="D5"><v>12.34</v></c>
    </row>
    <row r="6">
      <c r="A6"><v>3550308</v></c>
      <c r="C6" t="s"><v>3</v></c>
      <c r="D6"><v>5.6</v></c>
    </row>
  </sheetData>
</worksheet>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }

        let rows = read_xlsx_rows_from_bytes(&buf.into_inner()).expect("parse xlsx");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], vec!["Código Município Completo", "", "CAPAG", "Nota & Risco"]);
        assert_eq!(rows[1], vec!["2611606", "", "A", "12.34"]);
        assert_eq!(rows[2], vec!["3550308", "", "B+", "5.6"]);
    }

    #[test]
    fn streams_xlsx_identical_to_in_memory_reader() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <si><t>CO_MUNICIPIO</t></si>
  <si><t>FUN_CAT_0</t></si>
</sst>"#
                    .as_bytes(),
            )
            .unwrap();

            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            let mut sheet = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><worksheet><sheetData><row r=\"1\"><c r=\"A1\" t=\"s\"><v>0</v></c><c r=\"B1\" t=\"s\"><v>1</v></c></row>",
            );
            for i in 2..2000 {
                sheet.push_str(&format!(
                    "<row r=\"{i}\"><c r=\"A{i}\"><v>2611606</v></c><c r=\"B{i}\"><v>12.5</v></c></row>"
                ));
            }
            sheet.push_str("</sheetData></worksheet>");
            zw.write_all(sheet.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let raw = buf.into_inner();
        let mem = read_xlsx_rows_from_bytes(&raw).expect("mem");
        let mut streamed = Vec::new();
        let count = stream_xlsx_first_sheet_rows(Cursor::new(&raw), |row| {
            streamed.push(row.to_vec());
        })
        .expect("stream");
        assert_eq!(count, mem.len());
        assert_eq!(streamed, mem);
    }
}
