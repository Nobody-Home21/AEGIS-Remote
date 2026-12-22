"""Run: python3 -m managed_control.demo (offline contract demonstration)."""
from __future__ import annotations
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .registry import Registry, Principal
from .quick_access import QuickAccess, FullLocalPassword


def main():
    reg=Registry()
    tenant=reg.create_tenant('Engineering Lab','oidc://lab/owner')
    owner=Principal(tenant,'oidc://lab/owner')
    group=reg.create_group(owner,'Managed Workstations')
    token=reg.issue_key(owner,edition='host',group_id=group,uses=1)
    device_key=ec.generate_private_key(ec.SECP384R1())
    der=device_key.public_key().public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
    challenge=reg.issue_challenge(token,'DESKTOP-LAB01',der)
    proof=device_key.sign(Registry.challenge_transcript(challenge,'DESKTOP-LAB01'),
                          ec.ECDSA(hashes.SHA384()))
    assigned=reg.complete_enrollment(token,challenge['challenge_id'],der,proof)
    quick=QuickAccess()
    quick_initial=quick.visible_password
    quick.authorize(quick_initial)
    quick.end_session()
    full=FullLocalPassword()
    full.set_password('This is a lab secret, not a real password!')
    print('OFFLINE REFERENCE MODEL - no Rust Hub integration and no remote control')
    print('Managed Host ID:',assigned['device_id'])
    print('Tenant:',assigned['tenant_id'])
    print('Device group:',group)
    print('Quick Support ID:',quick.id)
    print('Quick Support password rotated:',quick.generation == 2)
    print('Full local password verifier exists:',full.verify_local('This is a lab secret, not a real password!'))
    print('Device list:',reg.list_devices(owner))
    reg.close()


if __name__=='__main__':main()
