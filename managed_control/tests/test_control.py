"""M39 domain tests: privileged access, scope, proof and ID issuance."""
from __future__ import annotations
import hashlib
import unittest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from managed_control import Registry, Principal, ControlError, QuickAccess
from managed_control.quick_access import FullLocalPassword


def device_key():
    private=ec.generate_private_key(ec.SECP384R1())
    public=private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return private,public


def register(reg, token, alias='office-01'):
    priv,pub=device_key()
    challenge=reg.issue_challenge(token,alias,pub)
    proof=priv.sign(Registry.challenge_transcript(challenge,alias), ec.ECDSA(hashes.SHA384()))
    return reg.complete_enrollment(token,challenge['challenge_id'],pub,proof)


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.reg=Registry()
        self.a=self.reg.create_tenant('Acme', 'oidc://example/owner-1')
        self.b=self.reg.create_tenant('Beta', 'oidc://example/owner-2')
        self.oa=Principal(self.a,'oidc://example/owner-1')
        self.ob=Principal(self.b,'oidc://example/owner-2')

    def tearDown(self): self.reg.close()

    def test_tenant_scoped_enrollment_and_stable_id_format(self):
        grp=self.reg.create_group(self.oa,'Support')
        key=self.reg.issue_key(self.oa,group_id=grp)
        enrolled=register(self.reg,key)
        self.assertEqual(enrolled['tenant_id'],self.a)
        self.assertEqual(enrolled['edition'],'host')
        self.assertEqual(len(enrolled['device_id']),16)
        self.assertTrue(enrolled['device_id'].isdigit())
        devices=self.reg.list_devices(self.oa)
        self.assertEqual(devices[0]['group_id'],grp)
        self.assertFalse(self.reg.list_devices(self.ob))

    def test_key_is_one_use_and_never_plaintext_in_db(self):
        key=self.reg.issue_key(self.oa)
        self.assertNotIn(key, repr(self.reg._db.execute('SELECT * FROM enrollment_keys').fetchall()))
        register(self.reg,key)
        with self.assertRaises(ControlError):
            self.reg.issue_challenge(key,'second',device_key()[1])

    def test_revoke_key_blocks_challenge(self):
        key=self.reg.issue_key(self.oa,uses=2)
        self.reg.revoke_key(self.oa,key.split('.')[1])
        with self.assertRaises(ControlError):self.reg.issue_challenge(key,'x',device_key()[1])

    def test_unsigned_or_other_key_may_not_claim_challenge(self):
        key=self.reg.issue_key(self.oa)
        p,pub=device_key()
        ch=self.reg.issue_challenge(key,'host01',pub)
        wrong,_=device_key()
        signature=wrong.sign(Registry.challenge_transcript(ch,'host01'),ec.ECDSA(hashes.SHA384()))
        with self.assertRaises(ControlError):
            self.reg.complete_enrollment(key,ch['challenge_id'],pub,signature)
        sig=p.sign(Registry.challenge_transcript(ch,'host01'),ec.ECDSA(hashes.SHA384()))
        item=self.reg.complete_enrollment(key,ch['challenge_id'],pub,sig)
        self.assertTrue(item['device_id'])
        with self.assertRaises(ControlError):
            self.reg.complete_enrollment(key,ch['challenge_id'],pub,sig)

    def test_public_key_swapping_and_alias_replay_rejected(self):
        key=self.reg.issue_key(self.oa)
        p,pub=device_key()
        ch=self.reg.issue_challenge(key,'office01',pub)
        signature=p.sign(Registry.challenge_transcript(ch,'different'),ec.ECDSA(hashes.SHA384()))
        with self.assertRaises(ControlError):self.reg.complete_enrollment(key,ch['challenge_id'],pub,signature)
        _,other=device_key()
        with self.assertRaises(ControlError):self.reg.complete_enrollment(key,ch['challenge_id'],other,signature)

    def test_cross_tenant_device_edit_denied(self):
        device=register(self.reg,self.reg.issue_key(self.oa))
        with self.assertRaises(ControlError):
            self.reg.update_device(self.ob,device['device_id'],alias='stolen')
        with self.assertRaises(ControlError):
            self.reg.update_device(self.oa,device['device_id'],group_id=self.reg.create_group(self.ob,'other'))
        self.assertEqual(self.reg.list_devices(self.oa)[0]['alias'],'office-01')

    def test_operator_read_connect_but_cannot_issue_or_edit(self):
        self.reg.add_user(self.oa,'oidc://example/tech','operator')
        op=Principal(self.a,'oidc://example/tech')
        self.assertEqual(self.reg.list_devices(op),[])
        with self.assertRaises(ControlError):self.reg.issue_key(op)
        with self.assertRaises(ControlError):self.reg.create_group(op,'x')

    def test_disabled_device_retains_audit_history(self):
        device=register(self.reg,self.reg.issue_key(self.oa))
        self.reg.update_device(self.oa,device['device_id'],disabled=True)
        self.assertEqual(self.reg.list_devices(self.oa)[0]['disabled'],1)
        self.assertIn('device.update',[event['action'] for event in self.reg.audit_events(self.oa)])

    def test_role_change_and_disable_are_isolated(self):
        self.reg.add_user(self.oa,'oidc://example/user','viewer')
        target=Principal(self.a,'oidc://example/user')
        self.assertEqual(self.reg.list_devices(target),[])
        self.reg.change_user_role(self.oa,target.subject,'operator')
        self.reg.disable_user(self.oa,target.subject)
        with self.assertRaises(ControlError):self.reg.list_devices(target)
        with self.assertRaises(ControlError):self.reg.disable_user(self.oa,self.oa.subject)
        with self.assertRaises(ControlError):self.reg.change_user_role(self.ob,target.subject,'admin')

    def test_group_management_prevents_deleting_populated_group(self):
        grp=self.reg.create_group(self.oa,'Sales')
        key=self.reg.issue_key(self.oa,group_id=grp)
        device=register(self.reg,key)
        with self.assertRaises(ControlError):self.reg.delete_group(self.oa,grp)
        self.reg.update_device(self.oa,device['device_id'],clear_group=True)
        self.reg.rename_group(self.oa,grp,'Renamed')
        self.assertEqual(self.reg.list_groups(self.oa)[0]['name'],'Renamed')
        self.reg.delete_group(self.oa,grp)
        self.assertFalse(self.reg.list_groups(self.oa))

    def test_scoped_group_admin_can_see_only_assigned_devices(self):
        g1=self.reg.create_group(self.oa,'Operations')
        g2=self.reg.create_group(self.oa,'Finance')
        self.reg.add_user(self.oa,'oidc://example/groupadmin','group_admin',g1)
        actor=Principal(self.a,'oidc://example/groupadmin')
        own=register(self.reg,self.reg.issue_key(self.oa,group_id=g1),'own')
        other=register(self.reg,self.reg.issue_key(self.oa,group_id=g2),'other')
        self.assertEqual(len(self.reg.list_devices(actor)),1)
        self.assertEqual(self.reg.list_groups(actor)[0]['id'],g1)
        self.reg.update_device(actor,own['device_id'],alias='renamed')
        with self.assertRaises(ControlError):self.reg.update_device(actor,other['device_id'],alias='stolen')
        with self.assertRaises(ControlError):self.reg.update_device(actor,own['device_id'],group_id=g2)
        with self.assertRaises(ControlError):self.reg.create_group(actor,'escape')
        with self.assertRaises(ControlError):self.reg.issue_key(actor,group_id=g1)

    def test_group_admin_requires_valid_tenant_group(self):
        group=self.reg.create_group(self.ob,'other-team')
        with self.assertRaises(ControlError):self.reg.add_user(self.oa,'oidc://x','group_admin',group)
        with self.assertRaises(ControlError):self.reg.add_user(self.oa,'oidc://x','group_admin')

    def test_key_expires_and_bad_token_is_refused(self):
        key=self.reg.issue_key(self.oa)
        with self.assertRaises(ControlError):self.reg.issue_challenge(key+'extra','bad',device_key()[1])
        self.reg._db.execute('UPDATE enrollment_keys SET expires=0')
        with self.assertRaises(ControlError):self.reg.issue_challenge(key,'bad',device_key()[1])

    def test_replayed_challenge_expires(self):
        key=self.reg.issue_key(self.oa)
        p,pub=device_key()
        ch=self.reg.issue_challenge(key,'host',pub)
        sig=p.sign(Registry.challenge_transcript(ch,'host'),ec.ECDSA(hashes.SHA384()))
        self.reg._db.execute('UPDATE challenges SET expires=0')
        with self.assertRaises(ControlError):self.reg.complete_enrollment(key,ch['challenge_id'],pub,sig)

    def test_no_quick_bootstrap_via_host_token(self):
        with self.assertRaises(ControlError):self.reg.issue_key(self.oa,edition='quick')


class PasswordLifecycleTests(unittest.TestCase):
    def test_quick_rotates_after_session(self):
        q=QuickAccess()
        prior=q.visible_password
        self.assertEqual(len(q.id),16)
        self.assertFalse(q.authorize('incorrect'))
        self.assertTrue(q.authorize(prior))
        with self.assertRaises(ControlError):q.authorize(prior)
        q.end_session()
        self.assertNotEqual(q.visible_password,prior)
        self.assertEqual(q.generation,2)
        self.assertFalse(q.authorize(prior))
        q.close()
        with self.assertRaises(ControlError):_ = q.visible_password

    def test_quick_manual_reset_invalidates_password(self):
        q=QuickAccess()
        old=q.visible_password
        q.reset_password()
        self.assertNotEqual(old,q.visible_password)
        self.assertFalse(q.authorize(old))

    def test_quick_lockout_after_guesses(self):
        clock=[1000.0]
        q=QuickAccess(clock=lambda:clock[0])
        for _ in range(5):self.assertFalse(q.authorize('bad'))
        with self.assertRaises(ControlError):q.authorize(q.visible_password)
        clock[0]+=301
        self.assertTrue(q.authorize(q.visible_password))

    def test_full_custom_password_local_only(self):
        p=FullLocalPassword()
        with self.assertRaises(ControlError):p.set_password('password')
        p.set_password('correct horse battery long string 44')
        self.assertFalse(p.verify_local('wrong'))
        self.assertTrue(p.verify_local('correct horse battery long string 44'))
        p.clear()
        with self.assertRaises(ControlError):p.verify_local('correct horse battery long string 44')

if __name__=='__main__':unittest.main()
