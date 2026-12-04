//! Purity checks for `capiba-stoch`: `#![no_std]`, integer-only, zero dependencies, and `#![forbid(unsafe_code)]`.

use std::fs;
use std::path::{Path, PathBuf};

fn sources(directory: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).expect("readable") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn crate_sources() -> Vec<PathBuf> {
    let mut files = Vec::new();
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests"), &mut files);
    files
}

#[test]
fn capiba_stoch_is_integer_only_and_unsafe_free() {
    let float_32 = format!("f{}", 32);
    let float_64 = format!("f{}", 64);
    let raw_kw = format!("un{}", "safe");
    let allow_attr = format!("allow({raw_kw}_code)");
    let forbid_attr = format!("forbid({raw_kw}_code)");

    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let lib_text = fs::read_to_string(src_dir.join("lib.rs")).expect("lib.rs readable");
    assert!(
        lib_text.contains("#![no_std]"),
        "src/lib.rs must remain #![no_std]"
    );
    assert!(
        lib_text.contains("extern crate alloc;"),
        "src/lib.rs must declare extern crate alloc"
    );
    assert!(
        lib_text.contains(&forbid_attr),
        "src/lib.rs must carry #![forbid(unsafe_code)]"
    );
    assert!(
        lib_text.contains("#![deny(clippy::float_arithmetic)]"),
        "src/lib.rs must carry #![deny(clippy::float_arithmetic)]"
    );

    let mut scanned = 0;
    for path in crate_sources() {
        let text = fs::read_to_string(&path).expect("readable");
        for needle in [&float_32, &float_64] {
            assert!(
                !text.contains(needle.as_str()),
                "{}: contains {needle:?}",
                path.display()
            );
        }
        if path.starts_with(&src_dir) {
            assert!(
                !text.contains(&allow_attr),
                "{}: must not allow unsafe_code",
                path.display()
            );
            for (line_no, raw_line) in text.lines().enumerate() {
                let code = raw_line.split("//").next().unwrap_or("");
                let trimmed = code.trim();
                if trimmed.starts_with("#![") {
                    continue;
                }
                for opener in [
                    format!("{raw_kw} {{"),
                    format!("{raw_kw} fn "),
                    format!("{raw_kw} impl"),
                    format!("{raw_kw} trait"),
                    format!("{raw_kw} extern"),
                ] {
                    assert!(
                        !code.contains(&opener),
                        "{}:{}: contains {opener:?}",
                        path.display(),
                        line_no + 1
                    );
                }
            }
        }
        scanned += 1;
    }
    assert!(scanned >= 10, "expected full ported tree of capiba-stoch");
}

#[test]
fn capiba_stoch_has_zero_dependencies_and_no_build_script() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("readable");
    let deps_body = manifest.split("[dependencies]").nth(1).unwrap_or("");
    let has_dep_entries = deps_body
        .lines()
        .take_while(|l| !l.trim_start().starts_with('['))
        .any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        });
    assert!(
        !has_dep_entries,
        "capiba-stoch must declare zero external dependencies"
    );
    assert!(
        !manifest.contains("[dev-dependencies]"),
        "capiba-stoch must declare zero dev-dependencies"
    );
    assert!(
        !manifest.contains("[build-dependencies]"),
        "capiba-stoch must declare zero build-dependencies"
    );
    assert!(
        !manifest_dir.join("build.rs").exists(),
        "capiba-stoch must not ship a build script"
    );
}
