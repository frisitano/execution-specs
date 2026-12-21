"""
Verify canonical scheme/data/key claims with the recursive proof system.

The existing signature circuit accepts its original claim format. Other
claim sets require the extended recursive verifier, an explicit integration
point that tests may mock. Scheme-specific claim semantics belong to the
proved programs, not the block dependency collector.
"""

from typing import Final, Sequence, Tuple

from ethereum.crypto import lean_sphincs
from ethereum.exceptions import ValidationUnavailable

Claim = Tuple[int, bytes, bytes]
SIGNATURE_SCHEME: Final[int] = 0x10


class AggregateProofUnavailable(ValidationUnavailable):
    """The extended recursive proof verifier is not integrated."""


def verify_recursive(_claims: Sequence[Claim], _witness: bytes) -> bool:
    """Verify the exact scheme-tagged claim set in a recursive proof."""
    raise AggregateProofUnavailable("recursive claim verifier not integrated")


def verify(claims: Sequence[Claim], witness: bytes) -> bool:
    """Verify the canonical claims using the applicable proof circuit."""
    if all(scheme == SIGNATURE_SCHEME for scheme, _, _ in claims):
        return (
            lean_sphincs.verify_aggregate(
                [(key, data) for _, data, key in claims], witness
            )
            is True
        )
    return verify_recursive(claims, witness) is True
