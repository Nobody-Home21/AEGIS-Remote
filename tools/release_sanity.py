#!/usr/bin/env python3
"""Fail-closed M66 quality audit: source, Rust Hub, native Rust, WASM, release gates.

A source-contract PASS is *never* production or two-machine acceptance.
Invoked by CI and available locally on Windows with Python 3.11+.
No code generation, no autowrites of Cargo.lock, no Rustfmt --apply.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
RELEASE_GATES = {
    'G0': 'All native and WASM Rust targets, strict fmt/Clippy, tests, locked release builds',
    'G1': 'Hardware-bound identities, enrollment, signed grants and durable revocation',
    'G2': 'Two physical Windows systems with consent, view/control, STOP and lock/UAC tests',
    'G3': 'Authenticated live encrypted browser remote view and input',
    'G4': 'Session 0 safe Windows user broker, privilege boundaries and unattended policy',
    'G5': 'Tenant storage, IdP/JWKS rollover, relays, audit, high availability and DR',
    'G6': 'Independently signed installers, upgrade/repair/uninstall, rollback and restart acceptance',
    'G7': 'Self-hosted, hybrid relay and SaaS deployment end-to-end acceptance',
}


def root_fingerprint() -> str:
    """Immutable source fingerprint, excluding generated evidence/locks and build outputs."""
    h = hashlib.sha256()
    for location in ('Cargo.toml', 'rust-toolchain.toml'):
        content = (ROOT / location).read_bytes()
        h.update(location.encode() + b'\0' + hashlib.sha256(content).digest())
    for directory in ('crates', 'services', 'installer', 'tools', 'quality/tests', '.github/workflows'):
        folder = ROOT / directory
        for item in sorted(folder.rglob('*')):
            if not item.is_file() or item.suffix in ('.pyc','.pyo') or any(p in ('__pycache__','.pytest_cache') for p in item.parts):
                continue
            rel = item.relative_to(ROOT).as_posix()
            h.update(rel.encode() + b'\0' + hashlib.sha256(item.read_bytes()).digest())
    return h.hexdigest()


def missing_api_usage() -> list[str]:
    # Use exact removed egui Context invocation patterns, including ui.ctx().style().
    patterns = (re.compile(r'\bctx(?:\(\))?\.style\(\)'), re.compile(r'\bctx(?:\(\))?\.set_style\('))
    hits=[]
    for p in sorted((ROOT / 'crates').rglob('*.rs')):
        text=p.read_text(encoding='utf-8')
        for pattern in patterns:
            if pattern.search(text):
                hits.append(p.relative_to(ROOT).as_posix()+': '+pattern.pattern)
    return hits


def unused_aegis_ui_private_methods(source: str) -> list[str]:
    """Conservative pre-Cargo check for accidentally orphaned AegisApp methods.

    It is not a Rust compiler: it only guards private methods in the concrete
    AegisApp implementation, where all current invocations are explicit
    `self.method` / `Self::method` references. A full strict Clippy run remains
    mandatory for G0 acceptance and any other Rust code.
    """
    if 'impl AegisApp {' not in source or 'impl eframe::App for AegisApp' not in source:
        return ['UI implementation boundaries not found']
    implementation = '\n'.join(re.findall(r'(?ms)^impl AegisApp \{(.*?)^\}', source))
    private_names = re.findall(r'(?m)^    fn ([A-Za-z_][A-Za-z_0-9]*)\s*\(', implementation)
    unused = []
    for name in private_names:
        # A documented private-method reference is still a possible use,
        # including callbacks held as method pointers (no `(` required).
        reference = re.compile(r'\b(?:self\s*\.\s*|Self\s*::\s*|AegisApp\s*::\s*)' + re.escape(name) + r'\b')
        if reference.search(source) is None:
            unused.append(name)
    return unused


def validate_static_boundaries() -> list[str]:
    issues=[]
    ui_source = (ROOT / 'crates/aegis-ui/src/lib.rs').read_text(encoding='utf-8')
    unused = unused_aegis_ui_private_methods(ui_source)
    if unused:
        issues.append('Unused AegisApp private methods (strict Clippy dead-code risk): ' + ', '.join(unused))
    manifest=ROOT / 'Cargo.toml'
    if 'aegis-ui' not in manifest.read_text():issues.append('Rust workspace omits desktop UI')
    web=(ROOT / 'crates/aegis-web/src/lib.rs').read_text()
    if missing_api_usage():issues.extend(missing_api_usage())
    if 'style_of(egui::Theme::Dark)' not in web or 'set_style_of(egui::Theme::Dark' not in web:
        issues.append('WASM browser must use explicit egui 0.37 theme style')
    if 'show_boot_error();' not in web:issues.append('Web preview silently fails on renderer startup')
    build=(ROOT / 'installer/Build-Web.ps1').read_text()
    if 'wasm32-unknown-unknown' not in build or 'clippy' not in build or '-D warnings' not in build:
        issues.append('WASM build is missing strict browser compilation gate')
    workflow=(ROOT / '.github/workflows/m66.yml').read_text()
    if 'cargo check --keep-going --locked --target wasm32-unknown-unknown' not in workflow:
        issues.append('CI has no explicit target-specific browser compilation step')
    nsi=(ROOT / 'installer/AEGIS-Engineering-Setup.nsi').read_text()
    if 'aegis-quicksupport.exe' in nsi:issues.append('Portable QuickSupport is incorrectly installed as a managed service')
    if 'AEGIS_FULL' not in nsi or 'AEGIS_HOST' not in nsi:
        issues.append('Full/Host installer edition isolation missing')
    if 'if ($Production)' not in (ROOT / 'installer/Build-Editions.ps1').read_text():
        issues.append('Installer must deny production packaging')
    if 'remote_ready: false' not in (ROOT / 'crates/aegis-common/src/lib.rs').read_text():
        issues.append('Unverified engine reported as remote-ready')
    return issues


def check_manifest() -> list[str]:
    path=ROOT/'SOURCE_MANIFEST.json'
    if not path.is_file():return ['SOURCE_MANIFEST.json missing']
    try:
        data=json.loads(path.read_text(encoding='utf-8'))
        entries=data.get('all_files', data.get('files', {}))
        if not isinstance(entries, dict) or not entries:
            return ['Manifest has no file hash entries']
        issues=[]
        for rel, expect in entries.items():
            p=(ROOT/rel).resolve()
            if not p.is_relative_to(ROOT.resolve()):issues.append(f'Unsafe manifest path: {rel}');continue
            expected_hash = expect.get('sha256') if isinstance(expect,dict) else expect
            if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest()!=expected_hash:
                issues.append('Missing or hash mismatch: '+rel)
        return issues
    except (ValueError,OSError,TypeError) as exc:
        return ['Invalid manifest: '+str(exc)]


def go_version_secure(version: str) -> bool:
    m=re.search(r'\bgo(\d+)\.(\d+)(?:\.(\d+))?\b',version)
    if not m:return False
    major,minor,patch=(int(m.group(1)),int(m.group(2)),int(m.group(3) or 0))
    return major>1 or (major==1 and (minor>27 or (minor==27 and patch>=5)))


def main() -> int:
    parser=argparse.ArgumentParser(description='AEGIS M66 read-only build and security sanity checks; NEVER approves production')
    parser.add_argument('--mode',choices=['source','full'],default='source',help='full requires native Rust, wasm target and reviewed Cargo.lock')
    parser.add_argument('--output',default='',help='Output directory for audit JSON, Markdown and per-step logs')
    args=parser.parse_args()
    when=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    out=Path(args.output).resolve() if args.output else ROOT/'dist'/'audit-evidence'/when
    out.mkdir(parents=True,exist_ok=True)
    steps=[]
    before=root_fingerprint()

    def record(name,status,reason,stdout=''):
        logfile=out/(f'{len(steps)+1:02d}-{re.sub(r"[^a-z0-9-]","-",name.lower())}.log')
        logfile.write_text(stdout,encoding='utf-8')
        steps.append(dict(name=name,status=status,detail=reason,log=logfile.name))
        print(f'[{status}] {name}: {reason}',flush=True)

    def command(name,argv,cwd=ROOT,timeout=600):
        if not shutil.which(argv[0]):
            record(name,'NOT_RUN',argv[0]+' unavailable')
            return
        try:
            r=subprocess.run(argv,cwd=cwd,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout,check=False)
            record(name,'PASS' if r.returncode==0 else 'FAIL',f'exit={r.returncode}',r.stdout)
        except subprocess.TimeoutExpired as e:
            record(name,'FAIL','time limit exceeded',str(e))

    issues=validate_static_boundaries()
    record('Source security and edition invariants','PASS' if not issues else 'FAIL', 'invariants verified' if not issues else '; '.join(issues))
    manifest_issues=check_manifest()
    record('Manifest SHA-256','PASS' if not manifest_issues else 'FAIL', 'all recorded files match' if not manifest_issues else '; '.join(manifest_issues))
    command('M66 source inventory',[sys.executable,'-B','tools/verify_m66.py'],timeout=120)
    command('Python source regression tests',[sys.executable,'-B','-m','pytest','-p','no:cacheprovider','-q','quality/tests'],timeout=600)
    # The production runtime is Rust-only from M27. Go is not a prerequisite.
    product_go = sorted(str(p.relative_to(ROOT)) for suffix in ('*.go','go.mod','go.sum') for p in ROOT.rglob(suffix))
    record('Rust-only backend language boundary','PASS' if not product_go else 'FAIL',
           'no Go application source or modules' if not product_go else ', '.join(product_go))
    hub=ROOT/'crates/aegis-hub'
    record('Rust Hub source and connector','PASS' if all((hub/f).is_file() for f in ('Cargo.toml','src/server.rs','src/ledger.rs','src/pki.rs','src/client.rs','src/bin/aegis-hub.rs','src/bin/aegis-link.rs')) else 'FAIL',
           'complete Rust Hub source is present' if hub.is_dir() else 'Rust Hub crate missing')
    lock=ROOT/'Cargo.lock'
    if lock.is_file():
        record('Reviewed Cargo.lock','NOT_VERIFIED','Lockfile exists; human dependency/security review cannot be inferred')
    else:
        record('Reviewed Cargo.lock','FAIL','Cargo.lock absent; native reproducible release gate cannot pass')
    if args.mode=='full':
        if platform.system()!='Windows':
            record('Windows native MSVC environment','NOT_RUN','Run on a Windows 11/Server 2025 validation machine')
        else:
            record('Windows native MSVC environment','NOT_VERIFIED','Windows detected; command checks required')
        command('Native Rustfmt',['cargo','fmt','--all','--','--check'],timeout=240)
        command('Rust Hub mTLS + ledger tests',['cargo','test','--locked','-p','aegis-hub','--all-targets'],timeout=1200)
        command('Rust native all-target check',['cargo','check','--locked','--workspace','--exclude','aegis-web','--all-targets'],timeout=1800)
        command('Rust native strict Clippy',['cargo','clippy','--locked','--workspace','--exclude','aegis-web','--all-targets','--','-D','warnings'],timeout=1800)
        command('Rust native integration tests',['cargo','test','--locked','--workspace','--exclude','aegis-web'],timeout=1800)
        if platform.system()=='Windows':
            command('Rust release Win64 binaries',['cargo','build','--locked','--release','--target','x86_64-pc-windows-msvc','--workspace','--exclude','aegis-web'],timeout=2400)
        else:
            record('Rust release Win64 binaries','NOT_RUN','Requires Windows MSVC host')
        command('WASM all-target check',['cargo','check','--locked','--target','wasm32-unknown-unknown','-p','aegis-web','-p','aegis-browser-session','--all-targets'],timeout=1800)
        command('WASM strict Clippy',['cargo','clippy','--locked','--target','wasm32-unknown-unknown','-p','aegis-web','-p','aegis-browser-session','--all-targets','--','-D','warnings'],timeout=1800)
        command('WASM release build',['cargo','build','--locked','--target','wasm32-unknown-unknown','-p','aegis-web','-p','aegis-browser-session','--release'],timeout=2400)
    else:
        record('Native Rust and WASM build gates','NOT_RUN','Source mode does not execute Cargo; run --mode full on qualified build host')
    after=root_fingerprint()
    record('Source immutability','PASS' if before==after else 'FAIL','source hashes unchanged' if before==after else 'code changed during audit')
    passed=sum(s['status']=='PASS' for s in steps)
    failed=sum(s['status']=='FAIL' for s in steps)
    notrun=sum(s['status'] in ('NOT_RUN','NOT_VERIFIED') for s in steps)
    g0='NOT_PASSED'
    # Only a complete native acceptance suite on Windows MAY be considered a
    # prerequisite. It still cannot independently approve G1-G7.
    if args.mode=='full' and platform.system()=='Windows' and all(s['status']=='PASS' for s in steps if s['name'] in (
            'Native Rustfmt','Rust native all-target check','Rust native strict Clippy',
            'Rust native integration tests','Rust release Win64 binaries','WASM all-target check',
            'WASM strict Clippy','WASM release build')) and lock.is_file() and all(s['status']=='PASS' for s in steps if s['name'] in ('Source security and edition invariants','Manifest SHA-256','Python source regression tests')):
        g0='PENDING_REVIEW'
    release=dict(
        schema='aegis.m20.comprehensive-quality-evidence.v1',timestamp_utc=datetime.now(timezone.utc).isoformat(),
        mode=args.mode,host_os=platform.system(),python_version=sys.version.split()[0],
        source_before=before,source_after=after,
        steps=steps,summary=dict(passed=passed,failed=failed,not_verified=notrun),
        G0=g0,
        gates={g:dict(status='NOT_ACCEPTED',requirement=req) for g,req in RELEASE_GATES.items()},
        commercial_release='NO_GO',
        rationale='A native build and source tests never constitute two-machine control, secure browser or SaaS acceptance.',
    )
    release['gates']['G0']['status']=g0
    (out/'verification.json').write_text(json.dumps(release,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    lines=[f'# AEGIS M66 audit — {args.mode}', '',
           '**Commercial release: NO-GO.**', '',
           f'Checks: {passed} PASS; {failed} FAIL; {notrun} not run or not verified.', '',
           '| Gate | Status | Requirement |','|---|---|---|']
    for g,item in release['gates'].items():
        lines.append(f"| {g} | {item['status']} | {item['requirement']} |")
    lines+=['', '## Executed checks', '', '| Check | Result | Detail |', '|---|---|---|']
    for step in steps:
        lines.append(f"| {step['name']} | {step['status']} | {step['detail'].replace('|','/')} |")
    lines+=['','Logs and full evidence: `verification.json` and numbered `.log` files. No source files were intentionally changed.']
    (out/'summary.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print(f'Quality evidence: {out}',flush=True)
    if args.mode=='full':
        return 0 if g0=='PENDING_REVIEW' and failed==0 else 1
    # Fail closed: any failed prerequisite is a nonzero exit, even when the
    # no source-only test or missing reviewed lockfile can authorize a release.
    return 1 if failed else 0


if __name__=='__main__':
    raise SystemExit(main())
