#!/usr/bin/env python3
"""AEGIS release-content guard: fail closed on private credentials, debug data and unsafe packages.

This checks a BUILT distribution, not the complete source tree. It does not
replace Authenticode, trusted dual signatures, SAST, malware scanning or an
independent review. Reuse only the well-defined release_integrity inventory.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys

from release_integrity import SecurityError, inventory, require

BANNED_EXTENSIONS = {'.pfx', '.p12', '.pdb', '.ilk', '.map', '.dmp', '.core', '.stackdump', '.ilk', '.kdbx'}
BANNED_EXACT = {'id_rsa', 'id_ed25519', '.env', '.env.production', '.env.local', 'ca-key.pem', 'server-key.pem', 'client-key.pem'}
BANNED_SUBSTRINGS = ('private-key', 'private_key', '.pem.key', 'credentials.json', 'service-account.json')
PEM_SECRET = re.compile(
    rb'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s+'
    rb'[A-Za-z0-9+/=\r\n]{32,}'
    rb'-----END (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----'
)
MAX_SECRET_SCAN = 64 * 1024 * 1024


def inspect_pe(path: Path) -> None:
    """Reject PDB/CodeView debug records in valid 64-bit Windows PE images."""
    data = path.read_bytes()
    require(len(data) >= 512 and data[:2] == b'MZ', f'Windows PE header missing: {path.name}')
    pointer = int.from_bytes(data[0x3c:0x40], 'little')
    require(0x40 <= pointer < len(data) - 200, f'PE header out of range: {path.name}')
    require(data[pointer:pointer + 4] == b'PE\0\0', f'PE signature invalid: {path.name}')
    coff = pointer + 4
    machine = int.from_bytes(data[coff:coff + 2], 'little')
    require(machine in (0x8664, 0x14c), f'unsupported PE architecture: {path.name}')
    section_count = int.from_bytes(data[coff + 2:coff + 4], 'little')
    opt_size = int.from_bytes(data[coff + 16:coff + 18], 'little')
    require(0 < section_count <= 96 and opt_size >= 96, f'PE layout invalid: {path.name}')
    opt = coff + 20
    magic = int.from_bytes(data[opt:opt + 2], 'little')
    require(magic in (0x20b, 0x10b), f'PE optional header invalid: {path.name}')
    directory_offset = opt + (112 if magic == 0x20b else 96)
    require(directory_offset + 8 * 7 <= opt + opt_size, f'PE directory truncated: {path.name}')
    debug_rva = int.from_bytes(data[directory_offset + 6 * 8:directory_offset + 6 * 8 + 4], 'little')
    debug_size = int.from_bytes(data[directory_offset + 6 * 8 + 4:directory_offset + 6 * 8 + 8], 'little')
    if debug_size == 0:
        return
    require(debug_size % 28 == 0 and debug_size <= 4096, f'PE debug directory invalid: {path.name}')
    section_base = opt + opt_size

    def rva_to_offset(rva: int) -> int:
        for index in range(section_count):
            sec = section_base + 40 * index
            require(sec + 40 <= len(data), f'PE section truncated: {path.name}')
            virtual_size = int.from_bytes(data[sec + 8:sec + 12], 'little')
            virtual_addr = int.from_bytes(data[sec + 12:sec + 16], 'little')
            physical_size = int.from_bytes(data[sec + 16:sec + 20], 'little')
            physical_start = int.from_bytes(data[sec + 20:sec + 24], 'little')
            if virtual_addr <= rva < virtual_addr + max(virtual_size, physical_size):
                offset = physical_start + rva - virtual_addr
                require(offset < len(data), f'PE directory outside file: {path.name}')
                return offset
        raise SecurityError(f'PE debug directory unmappable: {path.name}')

    directory = rva_to_offset(debug_rva)
    require(directory + debug_size <= len(data), f'PE debug directory overflows: {path.name}')
    for offset in range(directory, directory + debug_size, 28):
        debug_type = int.from_bytes(data[offset + 12:offset + 16], 'little')
        if debug_type == 2:  # CodeView: commonly embeds absolute .pdb paths
            raise SecurityError(f'PE CodeView/PDB debug record forbidden: {path.name}')


def inspect_elf(path: Path) -> None:
    with path.open('rb') as fh:
        require(fh.read(4) == b'\x7fELF', f'ELF executable header missing: {path.name}')
    try:
        result = subprocess.run(['readelf', '-W', '-S', str(path)], capture_output=True,
                                text=True, timeout=15, check=True)
    except (FileNotFoundError, subprocess.SubprocessError) as error:
        raise SecurityError('readelf is required for hardened Linux ELF validation') from error
    for forbidden in ('.symtab', '.debug_', '.zdebug_', '.gnu_debuglink'):
        require(not re.search(r'\]\s+' + re.escape(forbidden) + r'[^\s]*\s', result.stdout),
                f'unstripped ELF symbol/debug section ({forbidden}): {path.name}')


def scan_embedded_private_material(path: Path) -> None:
    """Streaming PEM detection with a boundary overlap, not an entropy heuristic."""
    carry = b''
    checked = 0
    with path.open('rb') as fh:
        while block := fh.read(1024 * 1024):
            checked += len(block)
            require(checked <= MAX_SECRET_SCAN, f'release file too large for secret scan: {path.name}')
            data = carry + block
            require(not PEM_SECRET.search(data), f'embedded private-key material: {path.name}')
            carry = data[-4096:]


def validate(root: Path, native: str = 'auto') -> dict:
    records = inventory(root)
    pe = elf = 0
    for entry in records:
        rel = entry['path']
        path = root / rel
        name = path.name.lower()
        ext = path.suffix.lower()
        require(ext not in BANNED_EXTENSIONS and name not in BANNED_EXACT
                and not any(part in name for part in BANNED_SUBSTRINGS),
                f'private credential, development secret or debug artifact: {rel}')
        scan_embedded_private_material(path)
        if ext in ('.exe', '.dll', '.sys'):
            if native != 'none':
                inspect_pe(path)
            pe += 1
        if path.name in ('aegis-hub', 'aegis-link', 'aegis-host', 'aegis-remote') and ext == '':
            if native != 'none':
                inspect_elf(path)
            elf += 1
    if native == 'windows':
        require(pe > 0, 'hardened Windows package contains no executable PE artifacts')
    if native == 'linux':
        require(elf > 0, 'hardened Linux package contains no executable ELF artifacts')
    return {'files': len(records), 'pe': pe, 'elf': elf}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', required=True, type=Path)
    p.add_argument('--native', choices=('auto', 'none', 'windows', 'linux'), default='auto')
    args = p.parse_args()
    try:
        stats = validate(args.root, args.native)
        print(f'HARDENED CONTENT PASS: {stats["files"]} files, {stats["pe"]} PE and {stats["elf"]} ELF executables; no release credentials/debug data detected')
        return 0
    except (SecurityError, OSError, ValueError) as e:
        print(f'HARDENED CONTENT REJECTED: {e}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
