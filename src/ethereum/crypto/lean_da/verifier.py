"""
Declare the LeanDA proof operations assumed by this experimental fork.

The compiled guest, verification key, consensus gas cost and recursive
verifier remain integration work. These explicit stubs never accept proofs.
Tests replace individual operations, without installing a backend object.
"""

from ethereum_types.bytes import Bytes32

from ethereum.exceptions import ValidationUnavailable


class LeanDAUnavailable(ValidationUnavailable):
    """The required LeanDA proof operation is not implemented."""


def verification_key_hash() -> Bytes32:
    """Return the pinned compiled guest identity when integrated."""
    raise LeanDAUnavailable("LeanDA guest key is not integrated")


def verification_gas() -> int:
    """Return the fork's fixed verification cost when specified."""
    raise LeanDAUnavailable("LeanDA verification gas is not specified")


def verify_batch(
    _public_input_hash: bytes, _key_hash: bytes, _witness: bytes
) -> bool:
    """Verify a STARK against the exact externally derived public input."""
    raise LeanDAUnavailable("LeanDA STARK verification is not integrated")
