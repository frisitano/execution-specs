"""
LeanDA batch statement construction and verification.

The Python reference guest is executable here. Its compiled leanVM port,
recursive extraction prover and proof bindings remain external dependencies.
Unimplemented proof operations raise LeanDAUnavailable. Tests mock them.
"""

from typing import Sequence, Tuple

from ethereum_types.bytes import Bytes32

from ethereum.crypto.hash import keccak256
from ethereum.crypto.lean_da import commitments, guest, verifier
from ethereum.crypto.lean_da.verifier import (
    LeanDAUnavailable as LeanDAUnavailable,
)

Claim = Tuple[int, bytes, bytes]


def batch_public_input(roots: Sequence[Bytes32]) -> bytes:
    """Derive the original EIP batch statement and challenge pair."""
    return guest.encode_public_input(guest.derive_public_input(roots))


def batch_public_input_hash(roots: Sequence[Bytes32]) -> Bytes32:
    """Bind the flat batch commitment and both derived challenges."""
    return keccak256(
        commitments.PUBLIC_INPUT_DOMAIN + batch_public_input(roots)
    )


def verify_batch(
    roots: Sequence[Bytes32], key_hash: Bytes32, witness: bytes
) -> bool:
    """Reject malformed root lists before reading the guest key or backend."""
    roots = tuple(roots)

    if not roots:
        return False
    if any(len(root) != 32 for root in roots):
        return False
    if key_hash != verifier.verification_key_hash():
        return False
    return (
        verifier.verify_batch(
            batch_public_input_hash(roots), key_hash, witness
        )
        is True
    )
