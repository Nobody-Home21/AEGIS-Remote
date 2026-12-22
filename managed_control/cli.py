"""Local admin bootstrap and isolated HTTPS laboratory server CLI."""
from __future__ import annotations
import argparse
import os
from pathlib import Path

from .api_server import Service, start_loopback_tls
from .operator_tokens import OperatorTokens
from .oidc_auth import OidcAuthenticator
from .registry import ControlError, Principal, Registry


def main() -> None:
    p=argparse.ArgumentParser(description='AEGIS M40 laboratory management plane, NOT the Rust Hub')
    p.add_argument('--database',required=True,help='Absolute SQLite DB path inside private 0700 directory')
    sub=p.add_subparsers(dest='action',required=True)
    t=sub.add_parser('init-tenant')
    t.add_argument('--tenant-name',required=True)
    t.add_argument('--owner-subject',required=True)
    k=sub.add_parser('operator-token')
    k.add_argument('--tenant-id',required=True)
    k.add_argument('--subject',required=True)
    k.add_argument('--lifetime-seconds',type=int,default=900)
    s=sub.add_parser('serve')
    s.add_argument('--port',type=int,default=9445)
    s.add_argument('--tls-cert',required=True)
    s.add_argument('--tls-key',required=True)
    s.add_argument('--oidc-config',help='Private allowlisted issuer/audience/tenant/MFA JSON; disables local operator tokens')
    o=sub.add_parser('oidc-subject',help='Generate deterministic registry subject for an OIDC user')
    o.add_argument('--issuer',required=True)
    o.add_argument('--sub',required=True)
    a=p.parse_args()
    db=Path(a.database)
    if not db.is_absolute() or db.parent.is_symlink():
        p.error('database must be an absolute path with a nonlinked parent')
    if not db.parent.exists():
        db.parent.mkdir(mode=0o700,parents=True,exist_ok=False)
    if db.parent.is_symlink() or (db.parent.stat().st_mode & 0o077):
        p.error('database parent must already be owner-only; refusing to change permissions')
    registry=Registry(str(db))
    try:
        if a.action=='init-tenant':
            print('TENANT_ID='+registry.create_tenant(a.tenant_name,a.owner_subject))
        elif a.action=='operator-token':
            operator=OperatorTokens(registry)
            token=operator.issue_local(Principal(a.tenant_id,a.subject),a.lifetime_seconds)
            print('OPERATOR_TOKEN='+token)
            print('WARNING: one-time lab token. Do not place in logs or browser storage. Expires automatically.')
        elif a.action=='oidc-subject':
            print('OIDC_SUBJECT='+OidcAuthenticator.subject(a.issuer,a.sub))
        elif a.action=='serve':
            oidc = OidcAuthenticator.from_private_config(registry,Path(a.oidc_config)) if a.oidc_config else None
            server=start_loopback_tls(Service(registry,oidc=oidc),a.port,a.tls_cert,a.tls_key)
            print('AEGIS M40 LAB control API bound to https://127.0.0.1:'+str(a.port),flush=True)
            print('Not the Rust Hub: no relay/session control; HTTPS loopback only.',flush=True)
            print('OIDC+MFA access-token verification: '+('REQUIRED' if oidc else 'DISABLED'),flush=True)
            try: server.serve_forever(poll_interval=0.1)
            finally: server.server_close()
    finally:
        registry.close()


if __name__=='__main__':
    main()
