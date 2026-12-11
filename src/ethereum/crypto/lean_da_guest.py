"""
Reference LeanDA guest for the original EIP-8479 batch statement.

The batch commitment and challenge seed hash the count-prefixed ordered root
list under separate domains. The verifier derives the public challenges; the
guest binds its private blobs to the commitment and checks both relations.
This is executable reference code, not a leanVM compiler or STARK backend.
"""

from dataclasses import dataclass
from typing import Final, Sequence, Tuple, final

from ethereum_types.bytes import Bytes, Bytes32

from ethereum.crypto.hash import keccak256

BLOB_BYTES: Final[int] = 131072
EXTENDED_BLOB_BYTES: Final[int] = 2 * BLOB_BYTES
CELL_BYTES: Final[int] = 2048
CELL_LEAF_DOMAIN: Final[bytes] = b"\x17\x00\x00\x00"
CELL_NODE_DOMAIN: Final[bytes] = b"\x18\x00\x00\x00"
BATCH_DOMAIN: Final[bytes] = b"\x14\x00\x00\x00"
CHALLENGE_DOMAIN: Final[bytes] = b"\x15\x00\x00\x00"
PUBLIC_INPUT_DOMAIN: Final[bytes] = b"\x16\x00\x00\x00"
FIELD_MASK: Final[int] = 2**64 - 1


@final
@dataclass(frozen=True)
class PublicInput:
    """Bind the batch commitment and its ordered membership challenges."""

    blob_batch_commitment: Bytes32
    reed_solomon_challenges: Tuple[Bytes, Bytes]


@final
@dataclass(frozen=True)
class PrivateInput:
    """Supply the extended blobs whose validity the guest establishes."""

    blobs: Sequence[Bytes]


def _merkle_levels(
    leaves: Sequence[Bytes32], node_domain: bytes
) -> list[list[Bytes32]]:
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        nodes = levels[-1]
        levels.append(
            [
                keccak256(node_domain + nodes[i] + nodes[i + 1])
                for i in range(0, len(nodes), 2)
            ]
        )
    return levels


def compute_blob_commitment(blob: Bytes) -> Bytes32:
    """Commit the fixed-size cells using the EIP's unchanged blob tree."""
    if len(blob) != EXTENDED_BLOB_BYTES:
        raise ValueError("invalid extended blob width")
    leaves = [
        keccak256(CELL_LEAF_DOMAIN + blob[i : i + CELL_BYTES])
        for i in range(0, len(blob), CELL_BYTES)
    ]
    return _merkle_levels(leaves, CELL_NODE_DOMAIN)[-1][0]


def encode_blob_commitments(roots: Sequence[Bytes32]) -> Bytes:
    """Encode the count-prefixed ordered full roots, retaining repeats."""
    roots = tuple(roots)
    if len(roots) >= 2**64 or any(len(root) != 32 for root in roots):
        raise ValueError("invalid batch roots")
    return Bytes(len(roots).to_bytes(8, "little") + b"".join(roots))


def compute_batch_commitment(roots: Sequence[Bytes32]) -> Bytes32:
    """Hash the canonical root-list encoding under the batch domain."""
    return keccak256(BATCH_DOMAIN + encode_blob_commitments(roots))


def derive_public_input(roots: Sequence[Bytes32]) -> PublicInput:
    """Derive the verifier's commitment and challenges from the root list."""
    encoded = encode_blob_commitments(roots)
    commitment = keccak256(BATCH_DOMAIN + encoded)
    seed = keccak256(CHALLENGE_DOMAIN + encoded)
    return PublicInput(commitment, (Bytes(seed[:16]), Bytes(seed[16:])))


def encode_public_input(public_input: PublicInput) -> Bytes:
    """Encode the committed batch and the ordered challenge pair."""
    if (
        len(public_input.blob_batch_commitment) != 32
        or len(public_input.reed_solomon_challenges) != 2
        or any(
            len(value) != 16 for value in public_input.reed_solomon_challenges
        )
    ):
        raise ValueError("invalid guest public input")
    return Bytes(
        public_input.blob_batch_commitment
        + b"".join(public_input.reed_solomon_challenges)
    )


def _field_multiply(left: int, right: int) -> int:
    result = 0
    while right:
        if right & 1:
            result ^= left
        right >>= 1
        left <<= 1
        if left >> 64:
            left ^= (1 << 64) | 0x1B
    return result


def _field_inverse(value: int) -> int:
    if value == 0:
        raise ValueError("cannot invert zero")
    result = 1
    exponent = 2**64 - 2
    while exponent:
        if exponent & 1:
            result = _field_multiply(result, value)
        value = _field_multiply(value, value)
        exponent >>= 1
    return result


def _symbol_scalar(scalar: int, symbol: int) -> int:
    return _field_multiply(scalar, symbol & FIELD_MASK) | (
        _field_multiply(scalar, symbol >> 64) << 64
    )


def _symbol_multiply(left: int, right: int) -> int:
    left_low, left_high = left & FIELD_MASK, left >> 64
    right_low, right_high = right & FIELD_MASK, right >> 64
    low = _field_multiply(left_low, right_low)
    high = _field_multiply(left_high, right_high)
    cross = _field_multiply(left_low ^ left_high, right_low ^ right_high)
    return (low ^ high) | (
        (cross ^ low ^ high ^ _field_multiply(2, high)) << 64
    )


def verify_reed_solomon_relation(blob: Bytes, challenge: Bytes) -> bool:
    """Check the EIP's additive-code membership relation for one challenge."""
    if len(blob) != EXTENDED_BLOB_BYTES or len(challenge) != 16:
        raise ValueError("invalid membership input width")
    levels = (BLOB_BYTES // 16).bit_length() - 1
    constants: list[int] = []
    for level in range(levels):
        value = 1 << level
        for constant in constants:
            value = _field_multiply(value, value ^ constant)
        constants.append(value)
    inverses = [_field_inverse(value) for value in constants]
    challenge_powers = [int.from_bytes(challenge, "little")]
    for _ in range(levels - 1):
        value = challenge_powers[-1]
        challenge_powers.append(_symbol_multiply(value, value))
    inner_product = 0
    for index in range(len(blob) // 16):
        symbol = int.from_bytes(blob[index * 16 : (index + 1) * 16], "little")
        if symbol == 0:
            continue
        value, weight = index, 1
        for constant, inverse, power in zip(
            constants, inverses, challenge_powers, strict=True
        ):
            scalar = _field_multiply(value, inverse)
            weight = _symbol_multiply(
                weight, 1 ^ _symbol_scalar(scalar, power)
            )
            value = _field_multiply(value, value ^ constant)
        inner_product ^= _symbol_multiply(symbol, weight)
    return inner_product == 0


def run_guest(public_input: PublicInput, private_input: PrivateInput) -> bool:
    """
    Require batch binding and both supplied checks for every blob.

    The verifier derives the challenges and authenticates this exact public
    input in the proof. The guest consumes the pair without deriving a seed.
    """
    if (
        len(public_input.blob_batch_commitment) != 32
        or len(public_input.reed_solomon_challenges) != 2
        or any(
            len(challenge) != 16
            for challenge in public_input.reed_solomon_challenges
        )
    ):
        raise ValueError("invalid guest public input")
    blobs = tuple(private_input.blobs)
    roots = [compute_blob_commitment(blob) for blob in blobs]
    if compute_batch_commitment(roots) != public_input.blob_batch_commitment:
        raise ValueError("guest blobs do not match the batch")
    for blob in blobs:
        for challenge in public_input.reed_solomon_challenges:
            if not verify_reed_solomon_relation(blob, challenge):
                raise ValueError("invalid Reed-Solomon relation")
    return True
