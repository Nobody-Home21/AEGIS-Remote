"""Functional offline integration and red-team authorization regression gates."""
from __future__ import annotations
import tempfile
from pathlib import Path
import unittest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from managed_control.registry import ControlError, Principal, Registry
from managed_control.enrollment_agent import EnrollmentAgent
from managed_control.portal_adapter import PortalAdapter
from managed_control.session_policy import SessionPolicy
from managed_control.quick_access import QuickAccess

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.reg=Registry()
        self.tenant=self.reg.create_tenant('Team Alpha','oidc://alpha/owner')
        self.other=self.reg.create_tenant('Team Beta','oidc://beta/owner')
        self.owner=Principal(self.tenant,'oidc://alpha/owner')
        self.outsider=Principal(self.other,'oidc://beta/owner')
        self.portal=PortalAdapter(self.reg)
        self.group=self.portal.create_group(self.owner,'HQ')

    def tearDown(self):
        self.reg.close()

    def make_host(self, alias='host1', group=None):
        token=self.reg.issue_key(self.owner,group_id=group if group is not None else self.group)
        return EnrollmentAgent('host',alias).enroll(self.reg,token)

    def test_host_and_full_receive_global_ids_and_bootstrap_cannot_be_reused(self):
        host=EnrollmentAgent('host','HQ-01')
        key=self.portal.issue_host_key(self.owner,self.group)
        info=host.enroll(self.reg,key)
        self.assertRegex(info.device_id,r'^\d{16}$')
        self.assertEqual(info.edition,'host')
        with self.assertRaises(ControlError):host.enroll(self.reg,key)
        with self.assertRaises(ControlError):EnrollmentAgent('host','another').enroll(self.reg,key)
        full=EnrollmentAgent('full','TechStation')
        fullkey=self.reg.issue_key(self.owner,edition='full')
        otherinfo=full.enroll(self.reg,fullkey)
        self.assertNotEqual(info.device_id,otherinfo.device_id)
        self.assertEqual(otherinfo.edition,'full')
        # A Full agent cannot use Host-scoped bootstrap credentials.
        with self.assertRaises(ControlError):EnrollmentAgent('full','wrong').enroll(self.reg,self.portal.issue_host_key(self.owner,self.group))

    def test_session_intent_rejects_cross_tenant_scoped_roles_and_disabled_devices(self):
        owned=self.make_host()
        policy=SessionPolicy(self.reg)
        with self.assertRaises(ControlError):policy.request(self.outsider,owned.device_id)
        self.reg.add_user(self.owner,'oidc://alpha/viewer','viewer')
        with self.assertRaises(ControlError):policy.request(Principal(self.tenant,'oidc://alpha/viewer'),owned.device_id)
        self.reg.add_user(self.owner,'oidc://alpha/tech','operator')
        tech=Principal(self.tenant,'oidc://alpha/tech')
        pending=policy.request(tech,owned.device_id)
        self.assertEqual(pending.state,'pending_target_authorization')
        self.assertEqual(policy.status(tech,pending.request_id),pending)
        with self.assertRaises(ControlError):policy.status(self.outsider,pending.request_id)
        self.portal.retire_device(self.owner,owned.device_id)
        with self.assertRaises(ControlError):policy.status(tech,pending.request_id)
        with self.assertRaises(ControlError):policy.request(tech,owned.device_id)

    def test_scoped_admin_cannot_read_tenant_wide_audit(self):
        self.reg.add_user(self.owner,'oidc://alpha/groupadmin','group_admin',self.group)
        scoped=Principal(self.tenant,'oidc://alpha/groupadmin')
        self.assertEqual(self.reg.list_devices(scoped),[])
        with self.assertRaises(ControlError):self.reg.audit_events(scoped)
        self.assertTrue(self.reg.audit_events(self.owner))
        self.reg.add_user(self.owner,'oidc://alpha/auditor','auditor')
        self.assertTrue(self.reg.audit_events(Principal(self.tenant,'oidc://alpha/auditor')))
        with self.assertRaises(ControlError):self.portal.users(scoped)

    def test_delete_group_rejects_active_credential_and_scoped_admin(self):
        key=self.portal.issue_host_key(self.owner,self.group,uses=2)
        with self.assertRaisesRegex(ControlError,'enrollment keys'):
            self.reg.delete_group(self.owner,self.group)
        self.reg.revoke_key(self.owner,key.split('.')[1])
        self.reg.add_user(self.owner,'oidc://alpha/groupadmin','group_admin',self.group)
        with self.assertRaisesRegex(ControlError,'group administrators'):
            self.reg.delete_group(self.owner,self.group)
        self.reg.disable_user(self.owner,'oidc://alpha/groupadmin')
        self.reg.delete_group(self.owner,self.group)

    def test_pending_challenge_rate_limit(self):
        token=self.reg.issue_key(self.owner,uses=20)
        for ix in range(64):
            self.reg.issue_challenge(token,'host'+str(ix),EnrollmentAgent('host','temp').public_key_der())
        with self.assertRaisesRegex(ControlError,'pending enrollment'):
            self.reg.issue_challenge(token,'sixth',EnrollmentAgent('host','temp').public_key_der())

    def test_users_and_devices_workflow(self):
        device=self.make_host()
        self.portal.add_user(self.owner,'oidc://alpha/operator','operator')
        users=self.portal.users(self.owner)
        self.assertTrue(any(u['subject']=='oidc://alpha/operator' for u in users))
        with self.assertRaises(ControlError):self.portal.users(Principal(self.tenant,'oidc://alpha/operator'))
        self.portal.rename_device(self.owner,device.device_id,'Reception')
        self.assertEqual(self.portal.devices(self.owner)[0]['alias'],'Reception')
        self.portal.retire_device(self.owner,device.device_id)
        self.assertEqual(self.portal.devices(self.owner)[0]['disabled'],1)
        self.portal.disable_user(self.owner,'oidc://alpha/operator')
        with self.assertRaises(ControlError):self.portal.devices(Principal(self.tenant,'oidc://alpha/operator'))
        self.assertIn('device.retire',[e['action'] for e in self.reg.audit_events(self.owner)])

    def test_group_scope_blocks_session_target(self):
        g2=self.reg.create_group(self.owner,'Other')
        otherhost=self.make_host('Other-PC',g2)
        self.reg.add_user(self.owner,'oidc://alpha/scoped','group_admin',self.group)
        scoped=Principal(self.tenant,'oidc://alpha/scoped')
        with self.assertRaises(ControlError):self.portal.request_connection(scoped,otherhost.device_id)

    def test_temporary_password_rotates_and_intent_is_not_authority(self):
        q=QuickAccess()
        p=q.visible_password
        self.assertFalse(q.authorize('wrong'))
        self.assertTrue(q.authorize(p))
        q.end_session()
        self.assertNotEqual(p,q.visible_password)
        # Quick password proves only to local QuickAccess model, not Registry.
        with self.assertRaises(ControlError):self.reg.issue_key(self.owner,edition='quick')

    def test_registry_persists_tenant_roles_and_tombstones(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            root.chmod(0o700)
            db=root/'state.db'
            reg=Registry(str(db))
            tenant=reg.create_tenant('Persistent','oidc://operator')
            owner=Principal(tenant,'oidc://operator')
            token=reg.issue_key(owner)
            receipt=EnrollmentAgent('host','Wallboard').enroll(reg,token)
            reg.retire_device(owner,receipt.device_id)
            reg.close()
            reopened=Registry(str(db))
            self.assertEqual(reopened.list_devices(owner)[0]['disabled'],1)
            self.assertIn('device.retire',[e['action'] for e in reopened.audit_events(owner)])
            reopened.close()

if __name__=='__main__':unittest.main()

def test_audit_failure_rolls_back_device_and_user_changes(monkeypatch):
    from managed_control.registry import Registry, Principal
    reg=Registry()
    tenant=reg.create_tenant('TxRollback','oidc:owner')
    actor=Principal(tenant,'oidc:owner')
    def broken(*args,**kwargs): raise RuntimeError('simulated audit write failure')
    monkeypatch.setattr(reg,'_audit',broken)
    import pytest
    with pytest.raises(RuntimeError):reg.add_user(actor,'oidc:new','viewer')
    assert reg._db.execute('SELECT count(*) FROM members WHERE subject=?',('oidc:new',)).fetchone()[0] == 0
    with pytest.raises(RuntimeError):reg.create_group(actor,'RollbackGroup')
    assert reg._db.execute('SELECT count(*) FROM groups WHERE name=?',('RollbackGroup',)).fetchone()[0] == 0
    reg.close()

def test_duplicate_device_public_key_is_denied_without_sql_error():
    from managed_control.registry import Registry, Principal, ControlError
    from managed_control.enrollment_agent import EnrollmentAgent
    import pytest
    reg=Registry()
    tenant=reg.create_tenant('Duplicate Test','oidc:owner')
    actor=Principal(tenant,'oidc:owner')
    first=reg.issue_key(actor)
    agent=EnrollmentAgent('host','Laptop')
    receipt=agent.enroll(reg,first)
    token=reg.issue_key(actor)
    public=agent.public_key_der()
    challenge=reg.issue_challenge(token,'SecondAlias',public)
    private=agent._EnrollmentAgent__private  # test-only, never application API
    sig=private.sign(Registry.challenge_transcript(challenge,'SecondAlias'),ec.ECDSA(hashes.SHA384()))
    with pytest.raises(ControlError,match='already enrolled'):
        reg.complete_enrollment(token,challenge['challenge_id'],public,sig)
    assert reg.list_devices(actor)[0]['id'] == receipt.device_id
    # The attempted transaction rolls back and does not consume the new token.
    assert reg._db.execute('SELECT remaining FROM enrollment_keys WHERE id=?',
                           (token.split('.')[1],)).fetchone()[0] == 1
    reg.close()


def test_one_use_enrollment_key_cannot_race_into_multiple_host_ids():
    from concurrent.futures import ThreadPoolExecutor
    from managed_control.registry import Registry, Principal, ControlError
    from managed_control.enrollment_agent import EnrollmentAgent
    reg=Registry()
    tenant=reg.create_tenant('Parallel Bootstrap','oidc:owner')
    actor=Principal(tenant,'oidc:owner')
    token=reg.issue_key(actor)
    def try_enroll(index):
        try:
            return EnrollmentAgent('host',f'host{index}').enroll(reg,token).device_id
        except ControlError:
            return None
    with ThreadPoolExecutor(max_workers=12) as pool:
        outcomes=list(pool.map(try_enroll,range(20)))
    assert len([s for s in outcomes if s]) == 1
    assert len(reg.list_devices(actor)) == 1
    reg.close()


def test_session_intent_rechecks_revoked_technician_role():
    from managed_control.registry import Registry, Principal, ControlError
    from managed_control.enrollment_agent import EnrollmentAgent
    from managed_control.session_policy import SessionPolicy
    import pytest
    reg=Registry()
    tenant=reg.create_tenant('Revocation','oidc:owner')
    admin=Principal(tenant,'oidc:owner')
    device=EnrollmentAgent('host','host').enroll(reg,reg.issue_key(admin))
    reg.add_user(admin,'oidc:tech','operator')
    tech=Principal(tenant,'oidc:tech')
    policy=SessionPolicy(reg)
    intent=policy.request(tech,device.device_id)
    reg.disable_user(admin,'oidc:tech')
    with pytest.raises(ControlError):policy.status(tech,intent.request_id)
    reg.close()

def test_portal_adapter_complete_offline_device_group_and_key_workflow():
    from managed_control.registry import Registry, Principal, ControlError
    from managed_control.enrollment_agent import EnrollmentAgent
    from managed_control.portal_adapter import PortalAdapter
    import pytest
    reg=Registry()
    a=reg.create_tenant('PortalTenant','oidc:owner')
    actor=Principal(a,'oidc:owner')
    app=PortalAdapter(reg)
    g=app.create_group(actor,'First')
    token=app.issue_host_key(actor,g,uses=2)
    device=EnrollmentAgent('host','PC1').enroll(reg,token)
    app.rename_group(actor,g,'Renamed')
    assert app.groups(actor)[0]['name']=='Renamed'
    newgroup=app.create_group(actor,'Second')
    app.assign_device_group(actor,device.device_id,newgroup)
    app.revoke_enrollment_key(actor,token.split('.')[1])
    app.delete_group(actor,g)
    app.disable_device(actor,device.device_id)
    assert app.devices(actor)[0]['disabled']==1
    assert any(x['action']=='key.revoke' for x in app.audit(actor))
    app.add_user(actor,'oidc:tech','operator')
    app.change_user_role(actor,'oidc:tech','viewer')
    assert any(x['role']=='viewer' for x in app.users(actor) if x['subject']=='oidc:tech')
    with pytest.raises(ControlError):app.issue_host_key(Principal(a,'oidc:tech'),newgroup)
    reg.close()
