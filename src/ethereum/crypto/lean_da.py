"""
The experimental LeanDA proof-backend binding.

The Python reference guest is executable here. Its compiled leanVM port,
recursive extraction prover and proof bindings remain external dependencies.
A missing or incompatible backend is unavailable, never a successful proof.
"""

from typing import Final, Protocol, Sequence, Tuple, cast

import py_lean_pq
from ethereum_types.bytes import Bytes32

from ethereum.crypto import lean_da_guest
from ethereum.crypto.hash import keccak256
from ethereum.exceptions import EthereumException

Claim = Tuple[int, bytes, bytes]
BATCH_COMMITMENT_SCHEME: Final[str] = "flat-v1"


class LeanDAUnavailable(EthereumException):
    """The pinned LeanDA guest API is not installed."""


class LeanDABackend(Protocol):
    """The exact guest profile and verification operations the fork needs."""

    batch_commitment_scheme: str
    verification_key_hash: bytes
    verification_gas: int

    def verify_batch(
        self, _public_input_hash: bytes, key_hash: bytes, witness: bytes
    ) -> bool:
        """Verify this guest returning True on the exact public input."""
        ...

    def verify_aggregate(
        self, claims: Sequence[Claim], witness: bytes
    ) -> bool:
        """Verify exactly the canonical scheme/data/key claims recursively."""
        ...


def backend() -> LeanDABackend:
    """Require the externally supplied guest API and fixed fork profile."""
    api = getattr(py_lean_pq, "leanda", None)
    if api is None:
        raise LeanDAUnavailable
    profile = cast(LeanDABackend, api)
    if (
        getattr(profile, "batch_commitment_scheme", None)
        != BATCH_COMMITMENT_SCHEME
        or len(profile.verification_key_hash) != 32
        or profile.verification_key_hash == bytes(32)
        or type(profile.verification_gas) is not int
        or profile.verification_gas <= 0
    ):
        raise LeanDAUnavailable("invalid LeanDA guest profile")
    return profile


def batch_public_input(roots: Sequence[Bytes32]) -> bytes:
    """Derive the original EIP batch statement and challenge pair."""
    return lean_da_guest.encode_public_input(
        lean_da_guest.derive_public_input(roots)
    )


def batch_public_input_hash(roots: Sequence[Bytes32]) -> Bytes32:
    """Bind the flat batch commitment and both derived challenges."""
    return keccak256(
        lean_da_guest.PUBLIC_INPUT_DOMAIN + batch_public_input(roots)
    )


def verify_batch(
    roots: Sequence[Bytes32], key_hash: Bytes32, witness: bytes
) -> bool:
    """Check the pinned guest identity before asking it to verify a batch."""
    roots = tuple(roots)
    profile = backend()
    if key_hash != profile.verification_key_hash:
        return False
    if not roots:
        return False
    return (
        profile.verify_batch(batch_public_input_hash(roots), key_hash, witness)
        is True
    )
