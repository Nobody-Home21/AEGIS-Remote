"""Provision a private reference installation offline. Run in a protected account directory."""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from hub import namesafe, pin


def write(path, raw):
    with path.open("xb") as f:
        f.write(raw)


def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def store(path, obj):
    tmp = path.with_suffix("." + secrets.token_hex(10) + ".tmp")
    write(tmp, encode(obj))
    os.replace(tmp, path)


def pem(cert):
    return cert.public_bytes(ser.Encoding.PEM)


def private(key, password=None):
    encryption = (
        ser.BestAvailableEncryption(password) if password else ser.NoEncryption()
    )
    return key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, encryption)


def keypair():
    return ec.generate_private_key(ec.SECP384R1())


def cert(key, name, issuer=None, signer=None, host=None):
    ca = issuer is None
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name[:64])])
    now = datetime.now(timezone.utc)
    until = now + timedelta(days=730 if ca else 180 if host else 90)
    if not ca:
        until = min(until, issuer.not_valid_after_utc)
        if until <= now:
            raise ValueError("The issuer expired.")
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if ca else issuer.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(until)
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                (signer or key).public_key()
            ),
            critical=False,
        )
    )
    if not ca:
        b = b.add_extension(
            x509.ExtendedKeyUsage(
                [
                    ExtendedKeyUsageOID.SERVER_AUTH
                    if host
                    else ExtendedKeyUsageOID.CLIENT_AUTH
                ]
            ),
            critical=False,
        )
    if host:
        try:
            san = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            san = x509.DNSName(host)
        b = b.add_extension(x509.SubjectAlternativeName([san]), critical=False)
    return b.sign(signer or key, hashes.SHA384())


def init(root, host, bind, port, password):
    if not 1 <= port <= 65535 or len(password) < 16:
        raise ValueError(
            "Use a valid port and a CA password of at least 16 characters."
        )
    bind = str(ipaddress.ip_address(bind))
    host = host.lower()
    try:
        addr = ipaddress.ip_address(host)
        authority = f"[{addr}]" if addr.version == 6 else str(addr)
    except ValueError:
        if len(host) > 253 or any(
            not re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", piece)
            for piece in host.split(".")
        ):
            raise ValueError("Invalid hostname.")
        authority = host
    origin = "https://" + authority + ("" if port == 443 else f":{port}")
    root.mkdir(mode=0o700)
    for part in ["offline", "server", "clients"]:
        (root / part).mkdir(mode=0o700)
    ca = keypair()
    issuer = cert(ca, "AEGIS Assist Private CA " + secrets.token_hex(4))
    key = keypair()
    leaf = cert(key, host, issuer, ca, host)
    write(root / "offline" / "signer.pem", private(ca, password))
    write(root / "server" / "ca.pem", pem(issuer))
    write(root / "server" / "server-key.pem", private(key))
    write(root / "server" / "server.pem", pem(leaf))
    write(root / "server" / "devices.json", encode({}))
    write(root / "server" / "config.json", encode(dict(origin=origin, bind=bind)))
    return origin


def issue(root, tenant, role, alias, ca_password, password):
    if (
        not all(namesafe(v) for v in (tenant, alias))
        or role not in ("host", "technician", "administrator")
        or len(password) < 16
    ):
        raise ValueError(
            "Check tenant, role, alias and PFX password. Use at least 16 characters."
        )
    folder = root / "clients" / f"{tenant}-{role}-{alias}"
    path = root / "server" / "devices.json"
    registry = json.loads(path.read_bytes())
    if any(
        d["tenant"] == tenant and d["alias"] == alias and not d["disabled"]
        for d in registry.values()
    ):
        raise ValueError("Active alias already exists.")
    ca = ser.load_pem_private_key(
        (root / "offline" / "signer.pem").read_bytes(), ca_password
    )
    issuer = x509.load_pem_x509_certificate((root / "server" / "ca.pem").read_bytes())
    if ca.public_key() != issuer.public_key():
        raise ValueError("Wrong signing identity.")
    key = keypair()
    leaf = cert(key, role + "-" + alias, issuer, ca)
    f = pin(leaf)
    support = f"{int(f[:16], 16) % 10**16:016d}" if role == "host" else ""
    if support and any(d["support_id"] == support for d in registry.values()):
        raise ValueError("Support ID collision.")
    registry[f] = dict(
        alias=alias, role=role, tenant=tenant, support_id=support, disabled=False
    )
    bundle = pkcs12.serialize_key_and_certificates(
        alias.encode(), key, leaf, [issuer], ser.BestAvailableEncryption(password)
    )
    folder.mkdir(mode=0o700)
    write(folder / "ca.pem", pem(issuer))
    write(folder / "identity.pfx", bundle)
    if role == "host":
        write(folder / "client-cert.pem", pem(leaf))
        write(folder / "client-key.pem", private(key))
    write(
        folder / "origin.txt",
        (
            json.loads((root / "server" / "config.json").read_bytes())["origin"] + "\n"
        ).encode(),
    )
    store(path, registry)
    return folder, f


def disable(path, fingerprint):
    registry = json.loads(path.read_bytes())
    if fingerprint not in registry:
        raise ValueError("Unknown device fingerprint.")
    registry[fingerprint]["disabled"] = True
    store(path, registry)


def ask(label):
    v = getpass.getpass(label + " password (16+ characters) ")
    if v != getpass.getpass("Confirm password "):
        raise ValueError("Passwords do not match.")
    if len(v) < 16:
        raise ValueError("Password too short.")
    return v.encode()


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="verb", required=True)
    init_args = sub.add_parser("init")
    init_args.add_argument("root", type=Path)
    init_args.add_argument("--host", required=True)
    init_args.add_argument("--bind", required=True)
    init_args.add_argument("--port", type=int, default=8443)
    new = sub.add_parser("issue")
    new.add_argument("root", type=Path)
    new.add_argument("tenant")
    new.add_argument("role", choices=["host", "technician", "administrator"])
    new.add_argument("alias")
    block = sub.add_parser("disable")
    block.add_argument("server", type=Path)
    block.add_argument("fingerprint")
    args = p.parse_args()
    if args.verb == "init":
        print(
            "New reference hub",
            init(args.root, args.host, args.bind, args.port, ask("Offline CA")),
        )
    elif args.verb == "issue":
        folder, f = issue(
            args.root,
            args.tenant,
            args.role,
            args.alias,
            getpass.getpass("CA password ").encode(),
            ask("New PFX"),
        )
        print("Device directory", folder)
        print("Fingerprint", f)
    else:
        disable(args.server / "devices.json", args.fingerprint)
        print("Device disabled in this registry.")


if __name__ == "__main__":
    main()
