"""M39-B/C proof-of-possession device enrollment adapter (IN-PROCESS ONLY).

This exercises automatic Hub-assigned IDs for Full/Host via the reference
registry. No network transport, account login, Windows CNG/TPM persistence, or
live Rust Hub integration exists. Never ship this as an unattended Windows agent.
"""
from __future__ import annotations
from dataclasses import dataclass
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .registry import ControlError, Registry

@dataclass(frozen=True)
class EnrollmentReceipt:
    device_id: str
    tenant_id: str
    edition: str
    alias: str

class EnrollmentAgent:
    """Process-local identity; future Windows agent must use a protected OS key."""
    def __init__(self, edition: str, alias: str):
        if edition not in ('host', 'full') or not isinstance(alias, str) or not alias.strip() or len(alias) > 64:
            raise ControlError('invalid edition or device alias')
        self.edition = edition
        self.alias = alias.strip()
        self.__private = ec.generate_private_key(ec.SECP384R1())
        self.__receipt: EnrollmentReceipt | None = None

    def public_key_der(self) -> bytes:
        return self.__private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    @property
    def assigned_id(self) -> str | None:
        return self.__receipt.device_id if self.__receipt else None

    def enroll(self, registry: Registry, token: str) -> EnrollmentReceipt:
        """Complete signed challenge with a tenant-scoped bootstrap token.

        Idempotent within this process. An actual agent must persist its
        nonexportable private key + receipt and reconcile ambiguous retries.
        """
        if self.__receipt is not None:
            raise ControlError('device already enrolled; bootstrap token must not be reused')
        public = self.public_key_der()
        challenge = registry.issue_challenge(token, self.alias, public)
        if challenge['edition'] != self.edition:
            raise ControlError('bootstrap token is not scoped to this edition')
        signed = Registry.challenge_transcript(challenge, self.alias)
        proof = self.__private.sign(signed, ec.ECDSA(hashes.SHA384()))
        result = registry.complete_enrollment(token, challenge['challenge_id'], public, proof)
        receipt = EnrollmentReceipt(**result)
        self.__receipt = receipt
        return receipt
