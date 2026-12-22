//! Cargo-executed source policy: no non-Rust application/runtime implementation.
//! Python/Powershell historical QA and NSIS packaging are separate build tools;
//! they are not linked into the Hub or deployed as application services.
use std::fs;
use std::path::{Path, PathBuf};

fn discover_runtime_sources(path: &Path, violations: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            discover_runtime_sources(&entry?.path(), violations)?;
        }
    } else if path.is_file() {
        let extension = path.extension().and_then(|v| v.to_str()).unwrap_or("");
        if matches!(
            extension,
            "go" | "js" | "jsx" | "ts" | "tsx" | "c" | "cc" | "cpp" | "cs"
        ) {
            violations.push(path.to_path_buf());
        }
    }
    Ok(())
}

#[test]
fn only_rust_application_and_service_runtime_sources() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = crate_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let mut violations = Vec::new();
    for folder in ["crates", "deploy", "services"] {
        discover_runtime_sources(&workspace.join(folder), &mut violations)
            .expect("source policy scan must finish");
    }
    assert!(
        violations.is_empty(),
        "non-Rust runtime source detected: {violations:?}"
    );
    assert!(
        !workspace.join("services").is_dir(),
        "retired non-Rust services directory reintroduced"
    );
    assert!(workspace
        .join("crates/aegis-hub/src/bin/aegis-hub.rs")
        .is_file());
    assert!(workspace
        .join("crates/aegis-hub/src/bin/aegis-link.rs")
        .is_file());
}
