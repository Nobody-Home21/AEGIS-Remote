#!/usr/bin/env python3
"""Offline, signed public-origin change for a STOPPED Linux AEGIS Hub.
Does not change endpoint identities, enrollments, server certificates or DNS.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlsplit

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--manifest', required=True, type=Path)
p.add_argument('--signature', required=True, type=Path)
p.add_argument('--trusted-public-key', required=True, type=Path)
# Both signatures are mandatory; the classical RSA signature remains for
# backward compatibility, but is never sufficient on its own.
p.add_argument('--pq-signature', required=True, type=Path)
p.add_argument('--pq-trusted-public-key', required=True, type=Path)
p.add_argument('--config', default='/etc/aegis-web/server.json', type=Path)
p.add_argument('--apply', action='store_true')
a = p.parse_args()
for f in (a.manifest,a.signature,a.trusted_public_key,a.pq_signature,a.pq_trusted_public_key,a.config):
    if not f.is_file() or f.is_symlink(): p.error('regular files only, no symlinks')
if a.manifest.stat().st_size > 16384: p.error('oversized policy')
manifest_bytes=a.manifest.read_bytes()
if len(manifest_bytes)>16384: p.error('oversized policy')
# Require modern OpenSSL and a verified ML-DSA-87 trust anchor supplied
# out of band, in addition to the legacy RSA-3072 signature. The update
# fails closed if either verifier/key/provider is unavailable.
import re
version=subprocess.run(['openssl','version'],check=True,capture_output=True,text=True).stdout
m=re.match(r'^OpenSSL\s+(\d+)\.(\d+)\.(\d+)',version)
if not m or tuple(map(int,m.groups())) < (3,5,0): p.error('OpenSSL 3.5 or later required for ML-DSA-87')
alg=subprocess.run(['openssl','pkey','-pubin','-in',str(a.pq_trusted_public_key),'-text_pub','-noout'],check=True,capture_output=True,text=True)
if 'ML-DSA-87' not in alg.stdout: p.error('Post-quantum verifier key must be ML-DSA-87')
# Two verifiers must check one unchanging byte sequence. The manifest path
# may be writable by a different account on the handoff computer.
with tempfile.TemporaryDirectory(prefix='aegis-origin-') as frozen_dir:
    frozen=Path(frozen_dir)/'verified.json'
    frozen.write_bytes(manifest_bytes)
    subprocess.run(['openssl','pkeyutl','-verify','-rawin','-pubin',
                    '-inkey',str(a.pq_trusted_public_key),'-in',str(frozen),'-sigfile',str(a.pq_signature)],
                    check=True,stdout=subprocess.DEVNULL)
    subprocess.run(['openssl','dgst','-sha256','-verify',str(a.trusted_public_key),
                    '-signature',str(a.signature),str(frozen)],check=True,stdout=subprocess.DEVNULL)
policy=json.loads(manifest_bytes)
if set(policy)!={'schema','revision','endpoints'} or policy['schema']!='aegis-endpoints-v1' or type(policy['revision']) is not int or policy['revision']<1: p.error('invalid policy')
endpoints=policy['endpoints']
if not isinstance(endpoints,list) or not 1<=len(endpoints)<=8 or len(set(endpoints))!=len(endpoints): p.error('invalid endpoints')
for value in endpoints:
    if not isinstance(value,str): p.error('invalid origin type')
    u=urlsplit(value)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.port not in (None,443) or u.path or u.query or u.fragment or value!=f'https://{u.hostname}': p.error('noncanonical HTTPS origin')
    try: ipaddress.ip_address(u.hostname)
    except ValueError: pass
    else: p.error('production origin must be a DNS name')
config=json.loads(a.config.read_text())
if set(config)!={'listen','public_url','tls_cert','tls_key','client_ca','state_file'}: p.error('unexpected server config')
if not config['listen'].endswith(':443'): p.error('expected port 443 listener')
new_origin=endpoints[0]
subprocess.run(['openssl','verify','-purpose','sslserver','-verify_hostname',urlsplit(new_origin).hostname,'-CAfile',config['client_ca'],config['tls_cert']],check=True)
rev_file=a.config.with_name('endpoint-policy-revision.json')
prev=0
if rev_file.exists():
    if rev_file.is_symlink(): p.error('revision symlink refused')
    prev_data=json.loads(rev_file.read_text())
    prev=prev_data['revision']
    if type(prev) is not int: p.error('invalid existing revision')
if policy['revision']<prev: p.error('downgrade refused')
if policy['revision']==prev and config['public_url']!=new_origin: p.error('revision conflict')
print(f'{config["public_url"]} -> {new_origin}, revision {policy["revision"]}')
if not a.apply:
    print('Dry run only. Stop aegis-web.service before --apply.')
else:
    if os.geteuid()!=0: p.error('root required')
    svc=subprocess.run(['systemctl','is-active','--quiet','aegis-web.service'])
    if svc.returncode==0: p.error('stop the Hub before editing public origin')
    config['public_url']=new_origin
    for dest, data in ((a.config,config),(rev_file,{'revision':policy['revision'],'endpoints':endpoints,'schema':policy['schema']})):
        fd,name=tempfile.mkstemp(prefix='.aegis-policy-',dir=dest.parent)
        try:
            with os.fdopen(fd,'w') as o:
                json.dump(data,o,indent=2)
                o.write('\n');o.flush();os.fsync(o.fileno())
            os.chmod(name,0o400)
            os.chown(name,a.config.stat().st_uid,a.config.stat().st_gid)
            os.replace(name,dest)
        finally:
            if os.path.exists(name):os.unlink(name)
    print('Configured. Validate DNS, service certificates and trusted endpoint rollout before restarting.')
