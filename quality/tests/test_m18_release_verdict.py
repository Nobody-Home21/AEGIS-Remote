"""Release completeness evaluation is deliberately NO-GO in unverified sources."""
import importlib.util, pathlib, hashlib
R=pathlib.Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('release_validator',R/'tools/evaluate_release.py')
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)

def test_no_gate_auto_passes_from_source_contract_checks():
    import json
    evidence=json.loads((R/'quality/G0-G7_EVIDENCE.json').read_text())
    assert len(evidence)==8
    complete,detail,errors=mod.assess(evidence,R/'quality')
    assert complete is False
    assert len(errors)==sum(len(x) for x in mod.GATES.values())

def test_checksum_and_path_guard():
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as d:
        root=pathlib.Path(d)
        (root/'proof.log').write_text('test evidence')
        record={'result':'PASS','path':'proof.log','sha256':hashlib.sha256(b'test evidence').hexdigest()}
        # Deliberately checking a populated file does not by itself prove execution.
        complete,detail,errors=mod.assess({'G0':{'windows_cargo_test':record}},root)
        assert detail['G0']['windows_cargo_test']['present_and_hash_matched']
        assert not complete and errors
        record['path']='../proof.log'
        complete,detail,errors=mod.assess({'G0':{'windows_cargo_test':record}},root)
        assert not detail['G0']['windows_cargo_test']['present_and_hash_matched']
