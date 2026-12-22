fn main() {
    if std::env::args().any(|a| a == "--self-test") {
        match aegis_session_client::smoke_test() {
            Ok(()) => {
                println!("M10 Rust hybrid encrypted localhost smoke: PASS (no desktop control)")
            }
            Err(e) => {
                eprintln!("M10 encrypted localhost smoke: FAIL: {e}");
                std::process::exit(1)
            }
        }
    } else {
        eprintln!("Usage: aegis-session-client --self-test\nNo public remote-control listener is enabled.");
        std::process::exit(2);
    }
}
