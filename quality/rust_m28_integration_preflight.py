"""Advisory M28 source-only integration guard; NOT a Rust compiler or live session.

Checks the Web egui-0.37 API migration and the control/relay boundaries
introduced by the managed Full/Host integration. Rust Cargo gates and real
Windows two-PC acceptance remain mandatory.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path


def inspect(web: str, ui: str, hub_ui: str, attended: str,
            hub_client: str, hub_link: str, ui_cargo: str, hub_server: str) -> list[str]:
    failures = []
    if '.show(ui.ctx(), |ui|' in web or '.show(ui, |ui|' not in web:
        failures.append('aegis-web: egui 0.37 CentralPanel.show requires &mut Ui')
    if 'impl eframe::App for WebPreview' not in web:
        failures.append('aegis-web: native eframe application missing')
    if 'mod hub_ui;' not in ui or not all(
        re.search(rf'\bhub\s*\.\s*{panel}\s*\(\s*ui\s*,', ui)
        for panel in ('technician_panel', 'host_panel')
    ):
        failures.append('aegis-ui: managed Rust Hub must be exposed in Full and Host')
    if 'hub_console: if matches!(edition, Edition::Desktop | Edition::Host)' not in ui:
        failures.append('aegis-ui: only Full/Host may start enrolled Hub UI connector')
    if 'aegis-hub = { path = "../aegis-hub" }' not in ui_cargo:
        failures.append('aegis-ui: Rust Hub direct Windows dependency missing')
    if 'relay_host_deferred' not in hub_client or 'bridge_deferred_host' not in hub_client:
        failures.append('aegis-hub: Host may consume single-use attended listener before viewer speaks')
    if 'relay_host_deferred' not in hub_link or 'relay_host_deferred' not in hub_ui:
        failures.append('aegis-link/Host UI: one-shot transport guard bypassed')
    if hub_client.find('let first = tokio::time::timeout') > hub_client.find('TcpStream::connect(endpoint)'):
        failures.append('aegis-hub: local Host TCP connection occurs before remote encrypted ClientHello')
    if 'prepare_relay' not in hub_client or 'prepared.bridge(local)' not in hub_ui:
        failures.append('aegis-ui: technician must establish WSS before inner viewer handshake')
    if 'Ipv4Addr::LOCALHOST, 0' not in hub_ui or '127.0.0.1:34930' in hub_ui:
        failures.append('aegis-ui: technician loopback bridge must bind ephemeral port')
    if 'fn same_scope(' not in hub_ui or 'same_scope(share.consent, false)' not in hub_ui:
        failures.append('aegis-ui: missing fail-closed transport/inner permission reconciliation')
    # M28 HF3: `clippy::collapsible_if` becomes a hard error with -D warnings.
    # Preserve the original short-circuit semantics: add_enabled/clicked is
    # evaluated only when no viewer or relay setup is already active. Do not
    # silence the lint, or change the UI widget's conditions.
    outer = (r'if\s+viewer\.is_none\(\)\s*&&\s*'
             r'self\.ready_port\.is_none\(\)\s*&&\s*!self\.viewer_started')
    if re.search(outer + r'\s*\{\s*if\s+ui\s*\.\s*add_enabled', hub_ui):
        failures.append('aegis-ui: nested Connect encrypted desktop if triggers strict Clippy collapsible_if')
    if not re.search(outer + r'\s*&&\s*ui\s*\.\s*add_enabled', hub_ui):
        failures.append('aegis-ui: Connect encrypted desktop must preserve single short-circuit Clippy-safe condition')
    if not re.search(
        outer + r'\s*&&\s*ui\s*\.\s*add_enabled\s*\(\s*'
        r'self\.fingerprint_verified\s*&&\s*'
        r'\(\s*!session\.access_id\.is_empty\(\)\s*\|\|\s*'
        r'if\s+session\.personal\s*\{\s*crate::personal::valid\(code\)\s*\}\s*else\s*\{\s*'
        r'aegis_lan::pairing_secret\(code\)\.is_ok\(\)\s*\}\s*\)\s*,\s*'
        r'egui::Button::new\("Connect encrypted desktop"\)',
        hub_ui,
    ):
        failures.append('aegis-ui: Hub relay button must require independently confirmed fingerprint AND valid pairing code')
    if '#[allow(clippy::collapsible_if)]' in hub_ui or '#[expect(clippy::collapsible_if)]' in hub_ui:
        failures.append('aegis-ui: Clippy suppressions are forbidden for the managed Hub UI')
    if 'approved_control != actual_control' not in attended:
        failures.append('aegis-attended: inner Host permission must equal approved Hub scope')
    if 'AttendedClient::connect(options)' not in attended:
        failures.append('aegis-attended: relay loopback must use the loopback client policy')
    if 'AttendedClient::connect_private_lab(options)' not in attended:
        failures.append('aegis-attended: existing direct private-LAN mode regressed')
    if attended.count('pairing_secret(one_time_code)') < 2 or 'host_identity_sec1' not in attended:
        failures.append('aegis-attended: encrypted identity and pairing code validation missing')
    if hub_ui.count('Command::Revoke') < 8 or 'console.stop_viewer()' not in ui or 'console.advertise(active || password, password, enhanced)' not in ui or 'console.poll_password(share)' not in ui:
        failures.append('aegis-ui: STOP or sharing lifecycle must revoke Hub sessions')
    if 'client.decide(&id, approved, control, &key)' not in hub_ui:
        failures.append('aegis-ui: enrolled Host decision must bind ephemeral identity')
    if 'fn host_local_socket_is_deferred_until_first_ciphertext_frame' not in hub_client:
        failures.append('aegis-hub: native delayed-attended regression test absent')
    if 'route("/v1/hosts/offline", put(host_offline))' not in hub_server or 'foreground_host_offline' not in hub_server:
        failures.append('aegis-hub: stopped foreground Host must revoke and remove presence immediately')
    if 'pub async fn offline(&self)' not in hub_client or hub_ui.count('client.offline().await') < 4 or 'if approved && !console_ready()' not in hub_ui or 'withdrawn = client.offline().await.is_ok()' not in hub_ui:
        failures.append('aegis-hub/Host UI: explicit offline transition is not enforced')
    if 'let present = h.presence.lock().await;' not in hub_server or 'drop(present);' not in hub_server:
        failures.append('aegis-hub: in-flight session request may bypass Host offline transition')
    return failures


def scan(root: Path) -> list[str]:
    if not (root / 'Cargo.toml').is_file():
        return ['Not an AEGIS Cargo workspace']
    names = [
        'crates/aegis-web/src/lib.rs',
        'crates/aegis-ui/src/lib.rs',
        'crates/aegis-ui/src/hub_ui.rs',
        'crates/aegis-ui/src/lan_ui.rs',
        'crates/aegis-hub/src/client.rs',
        'crates/aegis-hub/src/bin/aegis-link.rs',
        'crates/aegis-ui/Cargo.toml',
        'crates/aegis-hub/src/server.rs',
    ]
    try:
        texts = [(root / name).read_text(encoding='utf-8') for name in names]
    except (OSError, UnicodeError) as exc:
        return [f'Missing or unreadable M28 source: {exc}']
    return inspect(*texts)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    root = ap.parse_args().root.resolve()
    errors = scan(root)
    for err in errors:
        print('FAIL:', err)
    if errors:
        return 1
    print('PASS: M28 Web egui 0.37 source binding and Rust Hub/Host/Full consent + relay boundary checks.')
    print('NOTE: native Rust compilation, actual screen pixels, and cross-network Windows sessions are NOT verified.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
