"""
The assumed EIP-8479 LeanDA guest binding.

The guest and its Python API are external dependencies under the operator's
selected scope. Released signature-only bindings do not implement this API.
A missing API raises unavailable, never a successful proof result.
"""

from typing import Protocol, Sequence, Tuple, cast

import py_lean_pq
from ethereum_types.bytes import Bytes32

from ethereum.crypto.hash import keccak256
from ethereum.exceptions import EthereumException

Claim = Tuple[int, bytes, bytes]


class LeanDAUnavailable(EthereumException):
    """The pinned LeanDA guest API is not installed."""


class LeanDABackend(Protocol):
    """The exact guest profile and verification operations the fork needs."""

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
        len(profile.verification_key_hash) != 32
        or profile.verification_key_hash == bytes(32)
        or type(profile.verification_gas) is not int
        or profile.verification_gas <= 0
    ):
        raise LeanDAUnavailable("invalid LeanDA guest profile")
    return profile


def batch_public_input(roots: Sequence[Bytes32]) -> bytes:
    """Derive the proposal's batch commitment and both public challenges."""
    if (
        not roots
        or len(roots) >= 2**64
        or any(len(root) != 32 for root in roots)
    ):
        raise ValueError("invalid LeanDA batch roots")
    encoded = len(roots).to_bytes(8, "little") + b"".join(roots)
    commitment = keccak256(b"\x14\x00\x00\x00" + encoded)
    challenges = keccak256(b"\x15\x00\x00\x00" + encoded)
    return commitment + challenges


def batch_public_input_hash(roots: Sequence[Bytes32]) -> Bytes32:
    """Bind the batch count, ordered full roots and both derived challenges."""
    return keccak256(b"\x16\x00\x00\x00" + batch_public_input(roots))


def verify_batch(
    roots: Sequence[Bytes32], key_hash: Bytes32, witness: bytes
) -> bool:
    """Check the pinned guest identity before asking it to verify a batch."""
    profile = backend()
    if key_hash != profile.verification_key_hash:
        return False
    if not roots:
        return False
    return (
        profile.verify_batch(batch_public_input_hash(roots), key_hash, witness)
        is True
    )
