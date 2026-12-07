//! Pure-Rust `.xlsx` spreadsheet reader (`#![forbid(unsafe_code)]`, zero extra deps)
//! using `zip` + deterministic XML parsing for `xl/sharedStrings.xml`, `xl/workbook.xml`,
//! `xl/_rels/workbook.xml.rels`, and `xl/worksheets/sheet*.xml`.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};

use crate::common::csv::decode_html_entities;
use crate::common::zip::{list_zip_file_entries, open_zip_archive, read_zip_entry_to_string};

/// Extracts an XML attribute value with boundary checks so e.g. `ht=` never matches `t=`.
/// A leading `:` is accepted as a boundary so `id` can match `r:id` when unprefixed.
fn extract_xml_attr<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    for quote in ['"', '\''] {
        let pat = format!("{name}={quote}");
        let mut search_from = 0;
        while let Some(rel) = attrs[search_from..].find(&pat) {
            let idx = search_from + rel;
            let boundary_ok = idx == 0
                || attrs.as_bytes()[idx - 1].is_ascii_whitespace()
                || attrs.as_bytes()[idx - 1] == b':';
            if boundary_ok {
                let rest = &attrs[idx + pat.len()..];
                if let Some(end) = rest.find(quote) {
                    return Some(&rest[..end]);
                }
            }
            search_from = idx + pat.len();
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
        out.push_str(&decode_html_entities(
            &xml_slice[text_start..text_start + close_rel],
        ));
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

/// Extracts the first `<v ...>...</v>` element text, supporting attributes such as
/// `<v xml:space="preserve">` and decoding XML/HTML entities.
fn extract_first_v(cell_body: &str) -> Option<String> {
    let mut pos = 0;
    while let Some(rel) = cell_body[pos..].find("<v") {
        let start = pos + rel;
        let after = &cell_body[start + 2..];
        if !after
            .chars()
            .next()
            .is_some_and(|c| c == '>' || c.is_ascii_whitespace() || c == '/')
        {
            pos = start + 2;
            continue;
        }
        let gt_rel = cell_body[start..].find('>')?;
        if cell_body[start..start + gt_rel + 1].ends_with("/>") {
            return None;
        }
        let val_start = start + gt_rel + 1;
        let end_rel = cell_body[val_start..].find("</v>")?;
        return Some(decode_html_entities(
            &cell_body[val_start..val_start + end_rel],
        ));
    }
    None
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
        let c_type = extract_xml_attr(open_tag, "t").unwrap_or("");
        let col_idx = extract_xml_attr(open_tag, "r")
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
    haystack.windows(needle.len()).position(|w| w == needle)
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

fn read_shared_strings_from_archive<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> StoreResult<Vec<String>> {
    if archive.by_name("xl/sharedStrings.xml").is_err() {
        return Ok(Vec::new());
    }
    let buf = read_zip_entry_to_string(archive, "xl/sharedStrings.xml")?;
    Ok(parse_shared_strings(&buf))
}

fn find_first_sheet_name<R: Read + Seek>(archive: &mut zip::ZipArchive<R>) -> Option<String> {
    let mut sheet_names: Vec<String> = list_zip_file_entries(archive)
        .into_iter()
        .filter(|name| name.starts_with("xl/worksheets/sheet") && name.ends_with(".xml"))
        .collect();
    sheet_names.sort();
    sheet_names.into_iter().next()
}

fn parse_workbook_sheet_targets<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> Vec<(String, String)> {
    let mut rel_targets: HashMap<String, String> = HashMap::new();
    if let Ok(rels_xml) = read_zip_entry_to_string(archive, "xl/_rels/workbook.xml.rels") {
        let mut pos = 0;
        while let Some(rel) = rels_xml[pos..].find("<Relationship") {
            let start = pos + rel;
            let after = &rels_xml[start + 13..];
            if !after
                .chars()
                .next()
                .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
            {
                pos = start + 13;
                continue;
            }
            let Some(gt) = rels_xml[start..].find('>') else {
                break;
            };
            let tag = &rels_xml[start..start + gt + 1];
            if let (Some(id), Some(target)) =
                (extract_xml_attr(tag, "Id"), extract_xml_attr(tag, "Target"))
            {
                let clean = target.trim_start_matches('/');
                let full = if clean.starts_with("xl/") {
                    clean.to_owned()
                } else {
                    format!("xl/{clean}")
                };
                rel_targets.insert(id.to_owned(), full);
            }
            pos = start + gt + 1;
        }
    }

    let mut sheets = Vec::new();
    if let Ok(wb_xml) = read_zip_entry_to_string(archive, "xl/workbook.xml") {
        let mut pos = 0;
        while let Some(rel) = wb_xml[pos..].find("<sheet") {
            let start = pos + rel;
            let after = &wb_xml[start + 6..];
            if !after
                .chars()
                .next()
                .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
            {
                pos = start + 6;
                continue;
            }
            let Some(gt) = wb_xml[start..].find('>') else {
                break;
            };
            let tag = &wb_xml[start..start + gt + 1];
            if let Some(raw_name) = extract_xml_attr(tag, "name") {
                let name = decode_html_entities(raw_name);
                let rid = extract_xml_attr(tag, "r:id").or_else(|| extract_xml_attr(tag, "id"));
                if let Some(rid_val) = rid
                    && let Some(path) = rel_targets.get(rid_val)
                {
                    sheets.push((name, path.clone()));
                }
            }
            pos = start + gt + 1;
        }
    }
    sheets
}

fn resolve_sheet_zip_path(available: &[(String, String)], wanted: &str) -> Option<String> {
    let wanted_norm = normalize_pt_ascii(wanted);
    available
        .iter()
        .find(|(name, _)| {
            name.trim().eq_ignore_ascii_case(wanted) || normalize_pt_ascii(name) == wanted_norm
        })
        .map(|(_, path)| path.clone())
}

fn stream_xlsx_sheet_by_zip_path<R: Read + Seek, F: FnMut(&[String])>(
    archive: &mut zip::ZipArchive<R>,
    sheet_zip_path: &str,
    shared_strings: &[String],
    mut on_row: F,
) -> StoreResult<usize> {
    let sheet_file = archive.by_name(sheet_zip_path).map_err(|e| {
        StoreError::BadRequest(format!("Failed to open sheet '{sheet_zip_path}': {e}"))
    })?;

    let mut br = BufReader::with_capacity(64 * 1024, sheet_file);
    let mut buf = Vec::<u8>::with_capacity(128 * 1024);
    let mut chunk = [0_u8; 64 * 1024];
    let mut emitted = 0_usize;
    let mut eof = false;

    loop {
        if !eof {
            let n = br.read(&mut chunk).map_err(|e| {
                StoreError::BadRequest(format!("Failed to stream sheet '{sheet_zip_path}': {e}"))
            })?;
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
            let cells = parse_single_row_body(&row_body, shared_strings);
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

/// Reads all non-empty rows from the first worksheet of an `.xlsx` reader.
pub fn read_xlsx_rows_from_reader<R: Read + Seek>(reader: R) -> StoreResult<Vec<Vec<String>>> {
    let mut archive = open_zip_archive(reader, "xlsx")?;
    let shared_strings = read_shared_strings_from_archive(&mut archive)?;

    let sheet_name = find_first_sheet_name(&mut archive)
        .ok_or_else(|| StoreError::BadRequest(String::from("No worksheet found in XLSX.")))?;
    let sheet_xml = read_zip_entry_to_string(&mut archive, &sheet_name)?;
    Ok(parse_worksheet_rows(&sheet_xml, &shared_strings))
}

/// Reads all non-empty rows from the first worksheet of an `.xlsx` file on disk.
pub fn read_xlsx_rows_from_path(path: &Path) -> StoreResult<Vec<Vec<String>>> {
    let file = File::open(path).map_err(|e| {
        StoreError::BadRequest(format!("Failed to open XLSX '{}': {e}", path.display()))
    })?;
    read_xlsx_rows_from_reader(file)
}

/// Reads all non-empty rows from the first worksheet of an in-memory `.xlsx` byte slice.
pub fn read_xlsx_rows_from_bytes(bytes: &[u8]) -> StoreResult<Vec<Vec<String>>> {
    read_xlsx_rows_from_reader(Cursor::new(bytes))
}

/// Reads only the requested worksheets from an `.xlsx` reader, matching sheet names
/// case-insensitively or by normalized ASCII (`normalize_pt_ascii`).
pub fn read_xlsx_named_sheets_from_reader<R: Read + Seek>(
    reader: R,
    wanted_sheets: &[&str],
) -> StoreResult<BTreeMap<String, Vec<Vec<String>>>> {
    let mut archive = open_zip_archive(reader, "xlsx")?;
    let available = parse_workbook_sheet_targets(&mut archive);

    let mut selected: Vec<(String, String)> = Vec::new();
    for &wanted in wanted_sheets {
        if let Some(path) = resolve_sheet_zip_path(&available, wanted) {
            selected.push((wanted.to_owned(), path));
        }
    }

    if selected.is_empty() {
        return Ok(BTreeMap::new());
    }

    let shared_strings = read_shared_strings_from_archive(&mut archive)?;
    let mut out = BTreeMap::new();
    for (sheet_key, zip_path) in selected {
        if archive.by_name(&zip_path).is_err() {
            continue;
        }
        let sheet_xml = read_zip_entry_to_string(&mut archive, &zip_path)?;
        out.insert(sheet_key, parse_worksheet_rows(&sheet_xml, &shared_strings));
    }
    Ok(out)
}

/// Reads only the requested worksheets from an `.xlsx` file on disk.
pub fn read_xlsx_named_sheets_from_path(
    path: &Path,
    wanted_sheets: &[&str],
) -> StoreResult<BTreeMap<String, Vec<Vec<String>>>> {
    let file = File::open(path).map_err(|e| {
        StoreError::BadRequest(format!("Failed to open XLSX '{}': {e}", path.display()))
    })?;
    read_xlsx_named_sheets_from_reader(file, wanted_sheets)
}

/// Reads only the requested worksheets from an in-memory `.xlsx` byte slice.
pub fn read_xlsx_named_sheets_from_bytes(
    bytes: &[u8],
    wanted_sheets: &[&str],
) -> StoreResult<BTreeMap<String, Vec<Vec<String>>>> {
    read_xlsx_named_sheets_from_reader(Cursor::new(bytes), wanted_sheets)
}

/// Reads all non-empty worksheets from an in-memory `.xlsx` byte slice in workbook order.
pub fn read_xlsx_all_sheets_ordered_from_bytes(
    bytes: &[u8],
) -> StoreResult<Vec<(String, Vec<Vec<String>>)>> {
    let mut archive = open_zip_archive(Cursor::new(bytes), "xlsx")?;
    let mut targets = parse_workbook_sheet_targets(&mut archive);
    if targets.is_empty() {
        let mut sheet_paths: Vec<String> = list_zip_file_entries(&mut archive)
            .into_iter()
            .filter(|name| name.starts_with("xl/worksheets/sheet") && name.ends_with(".xml"))
            .collect();
        sheet_paths.sort();
        targets = sheet_paths.into_iter().map(|p| (p.clone(), p)).collect();
    }
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let shared_strings = read_shared_strings_from_archive(&mut archive)?;
    let mut out = Vec::with_capacity(targets.len());
    for (sheet_name, zip_path) in targets {
        if archive.by_name(&zip_path).is_err() {
            continue;
        }
        let sheet_xml = read_zip_entry_to_string(&mut archive, &zip_path)?;
        let rows = parse_worksheet_rows(&sheet_xml, &shared_strings);
        if !rows.is_empty() {
            out.push((sheet_name, rows));
        }
    }
    Ok(out)
}

/// Streams rows in 64 KiB chunks from the first worksheet of an `.xlsx` without loading
/// the full worksheet XML into memory.
pub fn stream_xlsx_first_sheet_rows<R: Read + Seek, F: FnMut(&[String])>(
    reader: R,
    on_row: F,
) -> StoreResult<usize> {
    let mut archive = open_zip_archive(reader, "xlsx")?;
    let shared_strings = read_shared_strings_from_archive(&mut archive)?;

    let sheet_name = find_first_sheet_name(&mut archive)
        .ok_or_else(|| StoreError::BadRequest(String::from("No worksheet found in XLSX.")))?;
    stream_xlsx_sheet_by_zip_path(&mut archive, &sheet_name, &shared_strings, on_row)
}

/// Streams rows in 64 KiB chunks from a named worksheet of an `.xlsx` without loading
/// the full worksheet XML into memory. Returns `Ok(0)` when the sheet is not found.
pub fn stream_xlsx_named_sheet_rows<R: Read + Seek, F: FnMut(&[String])>(
    reader: R,
    target_sheet_name: &str,
    on_row: F,
) -> StoreResult<usize> {
    let mut archive = open_zip_archive(reader, "xlsx")?;
    let available = parse_workbook_sheet_targets(&mut archive);
    let Some(sheet_zip_path) = resolve_sheet_zip_path(&available, target_sheet_name) else {
        return Ok(0);
    };
    if archive.by_name(&sheet_zip_path).is_err() {
        return Ok(0);
    }
    let shared_strings = read_shared_strings_from_archive(&mut archive)?;
    stream_xlsx_sheet_by_zip_path(&mut archive, &sheet_zip_path, &shared_strings, on_row)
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
        assert_eq!(
            rows[0],
            vec!["Código Município Completo", "", "CAPAG", "Nota & Risco"]
        );
        assert_eq!(rows[1], vec!["2611606", "", "A", "12.34"]);
        assert_eq!(rows[2], vec!["3550308", "", "B+", "5.6"]);
    }

    #[test]
    fn handles_attr_boundaries_v_attributes_entities_and_named_streaming() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <si><t xml:space="preserve">Coração &amp; Ação &#231; &#xE3;</t></si>
</sst>"#
                    .as_bytes(),
            )
            .unwrap();

            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Resumo" sheetId="1" r:id="rId1"/>
    <sheet name="Gest&#227;o" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>"#,
            )
            .unwrap();

            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/>
</Relationships>"#,
            )
            .unwrap();

            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(
                br#"<worksheet><sheetData><row r="1"><c r="A1"><v>ignore</v></c></row></sheetData></worksheet>"#,
            )
            .unwrap();

            zw.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
            zw.write_all(
                br#"<worksheet><sheetData>
  <row r="1">
    <c r="A1" ht="s" t="s"><v xml:space="preserve">0</v></c>
    <c r="B1" ht="s"><v xml:space="preserve">42.5</v></c>
  </row>
</sheetData></worksheet>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }

        let raw = buf.into_inner();
        let named = read_xlsx_named_sheets_from_bytes(&raw, &["Gestao", "Missing"]).unwrap();
        assert!(named.contains_key("Gestao"));
        assert!(!named.contains_key("Missing"));
        let rows = named.get("Gestao").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0], "Coração & Ação ç ã");
        assert_eq!(rows[0][1], "42.5");

        let mut streamed = Vec::new();
        let count = stream_xlsx_named_sheet_rows(Cursor::new(&raw), "Gestao", |row| {
            streamed.push(row.to_vec());
        })
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(streamed, *rows);

        let missing_count =
            stream_xlsx_named_sheet_rows(Cursor::new(&raw), "DoesNotExist", |_| {}).unwrap();
        assert_eq!(missing_count, 0);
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

        let all_sheets = read_xlsx_all_sheets_ordered_from_bytes(&raw).expect("all_sheets");
        assert_eq!(all_sheets.len(), 1);
        assert_eq!(all_sheets[0].1, mem);
    }
}
