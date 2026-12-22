"""M39-E tenant management adapter, callable only AFTER verified OIDC auth.

In-process business operations. It intentionally cannot listen on a network,
create user sessions, or trust self-asserted HTTP headers. A Rust integration
must bind the Principal to a verified issuer/audience/subject/MFA claim.
"""
from __future__ import annotations
from .registry import Principal, Registry
from .session_policy import SessionPolicy

class PortalAdapter:
    def __init__(self, registry: Registry):
        self._registry = registry
        self._sessions = SessionPolicy(registry)

    def devices(self, authenticated_actor: Principal):
        return self._registry.list_devices(authenticated_actor)

    def groups(self, authenticated_actor: Principal):
        return self._registry.list_groups(authenticated_actor)

    def users(self, authenticated_actor: Principal):
        return self._registry.list_users(authenticated_actor)

    def add_user(self, authenticated_actor: Principal, subject: str, role: str, group_scope=None):
        self._registry.add_user(authenticated_actor,subject,role,group_scope)

    def disable_user(self, authenticated_actor: Principal, subject: str):
        self._registry.disable_user(authenticated_actor,subject)

    def create_group(self, authenticated_actor: Principal, name: str):
        return self._registry.create_group(authenticated_actor,name)

    def rename_device(self, authenticated_actor: Principal, device_id: str, alias: str):
        self._registry.update_device(authenticated_actor,device_id,alias=alias)

    def retire_device(self, authenticated_actor: Principal, device_id: str):
        self._registry.retire_device(authenticated_actor,device_id)
        self._sessions.stop_all_for_target(device_id)

    def request_connection(self, authenticated_actor: Principal, device_id: str):
        return self._sessions.request(authenticated_actor,device_id)

    def issue_host_key(self, authenticated_actor: Principal, group_id: str, uses: int = 1):
        return self._registry.issue_key(authenticated_actor,edition='host',group_id=group_id,uses=uses)

    def change_user_role(self, authenticated_actor: Principal, subject: str,
                         role: str, group_scope=None):
        self._registry.change_user_role(authenticated_actor,subject,role,group_scope)

    def delete_group(self, authenticated_actor: Principal, group_id: str):
        self._registry.delete_group(authenticated_actor,group_id)

    def rename_group(self, authenticated_actor: Principal, group_id: str, name: str):
        self._registry.rename_group(authenticated_actor,group_id,name)

    def assign_device_group(self, authenticated_actor: Principal, device_id: str,
                            group_id: str):
        self._registry.update_device(authenticated_actor,device_id,group_id=group_id)

    def disable_device(self, authenticated_actor: Principal, device_id: str):
        self._registry.update_device(authenticated_actor,device_id,disabled=True)
        self._sessions.stop_all_for_target(device_id)

    def revoke_enrollment_key(self, authenticated_actor: Principal, key_id: str):
        self._registry.revoke_key(authenticated_actor,key_id)

    def audit(self, authenticated_actor: Principal):
        return self._registry.audit_events(authenticated_actor)
