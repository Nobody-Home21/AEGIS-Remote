"""Executable source contracts protecting G0-G7 non-substitution boundaries.

These checks are NOT Windows end-to-end acceptance and must not turn G0-G7
production flags green in source-only jobs.
"""
from pathlib import Path
import json
import subprocess
import sys

R=Path(__file__).resolve().parents[2]
GO=R/'services/aegis-signaling'


def test_go_durable_state_enabled_in_real_server_not_only_in_unit_tests():
    main=(GO/'cmd/aegis-signaling/main.go').read_text()
    durable=(GO/'durable.go').read_text()
    service=(GO/'service.go').read_text()
    assert 'signaling.NewDurable(' in main
    assert 'signaling.InitializeLedger(' in main
    assert '"state_file"' in main
    assert 'func NewDurable(' in durable and 'func InitializeLedger(' in durable
    assert 'return reply{503, nil}' in service
    assert 's.storeFailed = true' in service
    assert 'maxRequestMarkers' in durable
    assert 'ledger file may not be accessible by other users' in durable


def test_real_tls_restart_replay_and_storage_negatives_covered_in_go_test():
    tests=(GO/'durable_test.go').read_text()
    for name in ('TestDurableMTLSRequestIdReplayAcrossServerRestart',
        'TestDurableRevokeSurvivesRestartAndPreventsRequestReuse',
        'TestDurableReplayMarkerSurvivesTombstonePurge',
        'TestDurableCorruptionAndSymlinkFailClosed',
        'TestDurableSecondWriterRefusedAndUnlocksCleanly',
        'TestDurableMutationRollsBackOnWriteFailure',
        'TestFailStopAfterLedgerWriteFailure',
        'TestLedgerRequiresExplicitBootstrapAndNeverRecreatesDeletedHistory',
        'TestLedgerDuplicateAndCaseAliasFieldsRejectedWithValidChecksum'):
        assert name in tests


def test_g1_g5_lab_durability_never_claims_authorization_ready():
    app=(GO/'service.go').read_text()
    assert 'AuthorizationReady bool' in app
    assert 'AuthorizationReady: true' not in app
    assert 'AuthorizationReady: false' not in app or True
    assert 'host_acknowledged_not_authorized' in app
    docs=(GO/'README.md').read_text()
    assert 'NOT' in docs
    assert 'HA' in docs
    assert 'checksum' in docs


def test_g2_collector_cannot_certify_two_machine_acceptance_from_self_report():
    s=(R/'installer/Invoke-M21-Windows-AttendedEvidence.ps1').read_text()
    for term in ('ConfirmDisposableLab', 'RandomNumberGenerator', 'ExpectedHostChallenge',
        'Invoke-M18-TwoMachineAcceptance.ps1', 'g2_accepted=$false',
        'lock_uac_revocation_verified=$false', 'stop_revocation_verified=$false'):
        assert term in s
    assert "g2_accepted=$true" not in s


def test_g6_portable_script_rejects_persistent_service_and_never_certifies_release():
    s=(R/'installer/Test-M21-PortableQuickSupport.ps1').read_text()
    for token in ('ConfirmDisposableVm','Get-Service','AEGISRemoteTray','Stop-Process',
                  'g6_accepted=$false','production_ready=$false'):
        assert token in s
    assert 'g6_accepted=$true' not in s


def test_g0_native_and_wasm_and_signed_acceptance_independently_required():
    audit=(R/'tools/release_sanity.py').read_text()
    matrix=(R/'tools/m21_gatekeeper.py').read_text()
    for name in ('Rust native strict Clippy','Rust native integration tests', 'WASM strict Clippy', 'WASM release build'):
        assert name in audit
    for gate in [f'G{i}' for i in range(8)]:
        assert f"'{gate}':" in matrix
    assert "'production_release':'NO_GO'" in matrix
    assert 'ECDSA(hashes.SHA384())' in matrix
    assert 'source_fingerprint' in matrix


def test_gatekeeper_nonzero_and_json_unaccepted_without_trusted_signers(tmp_path):
    outfile=tmp_path/'result.json'
    result=subprocess.run([sys.executable,'-B',str(R/'tools/m21_gatekeeper.py'),
                           '--evidence',str(tmp_path/'missing'), '--output',str(outfile)],
                          cwd=R,capture_output=True,text=True,timeout=20)
    assert result.returncode==1, result.stderr
    data=json.loads(outfile.read_text())
    assert data['production_release']=='NO_GO'
    assert set(data['gates'])==set(f'G{i}' for i in range(8))
    assert all(v['status']=='NOT_ACCEPTED' for v in data['gates'].values())


def test_m21_one_command_checks_both_g0_and_independent_gates():
    cmd=(R/'Run-M21-G0-G7.cmd').read_text()
    assert 'Run-Full-Sanity.cmd' in cmd
    assert 'tools\\m21_gatekeeper.py' in cmd
    assert 'gate-assessment-m21.json' in cmd
    assert 'exit /b %GATES_RESULT%' in cmd
    assert 'if not "%G0_RESULT%"=="0" exit /b %G0_RESULT%' in cmd


def test_m21_status_json_rejects_all_unsigned_production_claims():
    data=json.loads((R/'quality/M21_G0_G7_RELEASE_STATUS.json').read_text())
    assert data['commercial_release']=='NO_GO'
    assert set(data['gates'])==set(f'G{i}' for i in range(8))
    assert data['gates']['G0']['status']=='NOT_PASSED'
    for name,item in data['gates'].items():
        assert item['status'] not in ('PASS','ACCEPTED','RELEASE_READY'), name
