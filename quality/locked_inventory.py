"""Write the cross-target Cargo inventory to a new file outside the signed source tree.
Includes build and test dependencies, not an assertion that every crate ships in every binary.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib
from urllib.parse import quote

root=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__)
p.add_argument("output",type=Path)
dest=p.parse_args().output
lock=(root/"Cargo.lock").read_bytes()
crates=tomllib.loads(lock.decode())["package"]
meta=json.loads(subprocess.check_output(["cargo","metadata","--locked","--offline","--format-version","1"],cwd=root))
packages={(x["name"],x["version"]):x for x in meta["packages"]}
if len(packages)!=len(crates):
    raise SystemExit("resolve all workspace packages and review duplicate sources")
components=[]
for c in sorted(crates,key=lambda x:(x['name'],x['version'])):
    name,version=c['name'],c['version']
    info=packages[name,version]
    if not info['source']:
        continue
    if info['source']!=c['source'] or c['source']!='registry+https://github.com/rust-lang/crates.io-index':
        raise SystemExit("unexpected registry source")
    purl='pkg:cargo/'+quote(name,safe='')+'@'+quote(version,safe='')
    item={'type':'library','bom-ref':purl,'name':name,'version':version,'purl':purl,
          'hashes':[{'alg':'SHA-256','content':c['checksum']}]}
    if info['license']:
        item['licenses']=[{'license':{'name':info['license']}}]
    components.append(item)
if len({x['bom-ref'] for x in components})!=len(components):
    raise SystemExit("ambiguous component reference")
bom={'bomFormat':'CycloneDX','specVersion':'1.5','version':1,
     'metadata':{'component':{'type':'application','name':'AEGIS Remote','version':'3.6.0.67',
                  'description':'M67 Cargo.lock inventory across target platforms including build and test dependencies.'},
                 'properties':[{'name':'aegis:cargo-lock:sha256','value':hashlib.sha256(lock).hexdigest()}]},
     'components':components}
with dest.open('x',encoding='utf-8') as fp:
    json.dump(bom,fp,indent=2)
    fp.write('\n')
print(len(components),'registry records')
