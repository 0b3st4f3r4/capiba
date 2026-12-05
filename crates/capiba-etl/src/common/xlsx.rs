//! Leitor puro-Rust de planilhas `.xlsx` (`#![forbid(unsafe_code)]`, zero deps extras)
//! usando `zip` + parser XML determinístico de `xl/sharedStrings.xml` e `xl/worksheets/sheet*.xml`.

use std::fs::File;
use std::io::{Cursor, Read, Seek};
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

        if row_cells.iter().any(|c| !c.is_empty()) {
            rows.push(row_cells);
        }
    }
    rows
}

fn find_first_sheet_name<R: Read + Seek>(archive: &mut zip::ZipArchive<R>) -> Option<String> {
    let mut sheet_names: Vec<String> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(file) = archive.by_index(i) {
            let name = file.name().to_owned();
            if name.starts_with("xl/worksheets/sheet") && name.ends_with(".xml") {
                sheet_names.push(name);
            }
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
}
