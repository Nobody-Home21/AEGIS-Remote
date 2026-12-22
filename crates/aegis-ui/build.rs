//! Link the same original icon into Explorer, taskbar and installed shortcuts.
use std::path::PathBuf;
use std::process::Command;
use std::{env, fs};

fn sdk_rc() -> PathBuf {
    if let Some(rc) = env::var_os("RC") {
        return rc.into();
    }
    if let Some(dir) = env::var_os("WindowsSdkVerBinPath") {
        let path = PathBuf::from(dir).join("x64/rc.exe");
        if path.is_file() {
            return path;
        }
    }
    if let Some(dir) = env::var_os("ProgramFiles(x86)") {
        let root = PathBuf::from(dir).join("Windows Kits/10/bin");
        if let Ok(entries) = fs::read_dir(root) {
            if let Some(path) = entries
                .flatten()
                .map(|e| e.path().join("x64/rc.exe"))
                .filter(|p| p.is_file())
                .max()
            {
                return path;
            }
        }
    }
    "rc.exe".into()
}

fn main() {
    println!("cargo:rerun-if-changed=assets/aegis.ico");
    println!("cargo:rerun-if-env-changed=WINDRES");
    println!("cargo:rerun-if-env-changed=RC");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo build directory"));
    let rc = dir.join("aegis.rc");
    fs::write(
        &rc,
        r#"1 ICON "assets/aegis.ico"
LANGUAGE 9, 1
1 VERSIONINFO
FILEVERSION 3,6,0,66
PRODUCTVERSION 3,6,0,66
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x2L
FILEOS 0x40004L
FILETYPE 0x1L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "The Palace Tech\0"
            VALUE "FileDescription", "AEGIS Remote M66 attended support - engineering build\0"
            VALUE "FileVersion", "3.6.0.66\0"
            VALUE "LegalCopyright", "Copyright (C) 2026 The Palace Tech. All rights reserved.\0"
            VALUE "ProductName", "AEGIS Remote\0"
            VALUE "ProductVersion", "3.6.0.66\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#,
    )
    .expect("write Windows resources");
    let msvc = env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    let res = dir.join(if msvc { "aegis.res" } else { "aegis-icon.o" });
    let cmd = if msvc {
        Command::new(sdk_rc())
            .arg("/nologo")
            .arg(format!("/fo{}", res.display()))
            .arg(&rc)
            .status()
    } else {
        let default = if cfg!(windows) {
            "windres"
        } else {
            "x86_64-w64-mingw32-windres"
        };
        Command::new(env::var_os("WINDRES").unwrap_or_else(|| default.into()))
            .args(["-O", "coff", "-i"])
            .arg(&rc)
            .arg("-o")
            .arg(&res)
            .status()
    };
    assert!(cmd.is_ok_and(|status| status.success()),"Unable to compile application icon. Check the Windows SDK rc.exe or set WINDRES for MinGW.");
    println!("cargo:rustc-link-arg-bins={}", res.display());
}
