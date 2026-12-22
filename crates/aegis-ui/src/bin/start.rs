#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]
fn main() -> eframe::Result {
    // The packager supplies these after building both installers. Never learn
    // expected hashes from a neighboring file at run time.
    aegis_ui::welcome::run([
        option_env!("AEGIS_FULL_SHA256").unwrap_or(""),
        option_env!("AEGIS_QUICK_SHA256").unwrap_or(""),
        option_env!("AEGIS_HOST_SHA256").unwrap_or(""),
    ])
}
