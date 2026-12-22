"""Historical hash checks use their original snapshot. Live tests use the current product."""
from pathlib import Path
from hashlib import sha256
import json
import pytest

@pytest.fixture(scope='session')
def m57_snapshot(tmp_path_factory):
    root=Path(__file__).resolve().parents[2]
    archive=root/'docs/history/m57/input'
    original=(archive/'SOURCE_MANIFEST.json.original').read_bytes()
    assert sha256(original).hexdigest()=='6da3ab3aa670328525f331c5d76783d5d6ed56bdccdf748de55a3a34222c00d1'
    work=tmp_path_factory.mktemp('m57')
    (work/'SOURCE_MANIFEST.json').write_bytes(original)
    for name,digest in json.loads(original)['files'].items():
        item=archive/(name+'.original')
        content=(item if item.is_file() else root/name).read_bytes()
        assert sha256(content).hexdigest()==digest,name
        target=work/name
        target.parent.mkdir(exist_ok=True,parents=True)
        target.write_bytes(content)
    return work
