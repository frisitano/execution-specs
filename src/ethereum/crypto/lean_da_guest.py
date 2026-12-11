"""
Reference LeanDA guest with selectively openable batch commitments.

This experimental extension of EIP-8479 replaces the flat batch hash with a
length-bound Merkle tree. It specifies executable guest behavior; it is not
a leanVM compiler, STARK prover or production verifier implementation.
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
# Fork-local domains for the proposed batch-tree extension.
BATCH_LEAF_DOMAIN: Final[bytes] = b"\x19\x00\x00\x00"
BATCH_NODE_DOMAIN: Final[bytes] = b"\x1a\x00\x00\x00"
BATCH_PADDING_DOMAIN: Final[bytes] = b"\x1b\x00\x00\x00"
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


@final
@dataclass(frozen=True)
class BatchOpening:
    """Locate one full blob root in the committed ordered batch."""

    index: int
    blob_commitment: Bytes32
    siblings: Sequence[Bytes32]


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


def _batch_levels(roots: Sequence[Bytes32]) -> list[list[Bytes32]]:
    if not 0 < len(roots) < 2**64 or any(len(root) != 32 for root in roots):
        raise ValueError("invalid batch roots")
    leaves = [keccak256(BATCH_LEAF_DOMAIN + root) for root in roots]
    width = 1 << (len(roots) - 1).bit_length()
    leaves.extend([keccak256(BATCH_PADDING_DOMAIN)] * (width - len(roots)))
    return _merkle_levels(leaves, BATCH_NODE_DOMAIN)


def _bind_count(count: int, tree_root: Bytes32) -> Bytes32:
    return keccak256(BATCH_DOMAIN + count.to_bytes(8, "little") + tree_root)


def compute_batch_commitment(roots: Sequence[Bytes32]) -> Bytes32:
    """Commit the ordered roots and their count, with canonical padding."""
    return _bind_count(len(roots), _batch_levels(roots)[-1][0])


def compute_batch_opening(
    roots: Sequence[Bytes32], index: int
) -> BatchOpening:
    """Open one root without disclosing the other roots in the batch."""
    if not 0 <= index < len(roots):
        raise ValueError("batch index out of range")
    levels = _batch_levels(roots)
    position = index
    siblings = []
    for nodes in levels[:-1]:
        siblings.append(nodes[position ^ 1])
        position //= 2
    return BatchOpening(index, roots[index], tuple(siblings))


def verify_batch_opening(
    commitment: Bytes32, count: int, opening: BatchOpening
) -> bool:
    """Authenticate a root's position and count against a batch commitment."""
    if (
        len(commitment) != 32
        or not 0 < count < 2**64
        or not 0 <= opening.index < count
        or len(opening.blob_commitment) != 32
        or len(opening.siblings) != (count - 1).bit_length()
        or any(len(sibling) != 32 for sibling in opening.siblings)
    ):
        return False
    node = keccak256(BATCH_LEAF_DOMAIN + opening.blob_commitment)
    position = opening.index
    for sibling in opening.siblings:
        left, right = (sibling, node) if position & 1 else (node, sibling)
        node = keccak256(BATCH_NODE_DOMAIN + left + right)
        position //= 2
    return _bind_count(count, node) == commitment


def derive_public_input(commitment: Bytes32) -> PublicInput:
    """Derive both challenges from the bound batch commitment."""
    if len(commitment) != 32:
        raise ValueError("invalid batch commitment width")
    seed = keccak256(CHALLENGE_DOMAIN + commitment)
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


def public_input_hash(public_input: PublicInput) -> Bytes32:
    """Identify the exact guest statement under its public-input domain."""
    return keccak256(PUBLIC_INPUT_DOMAIN + encode_public_input(public_input))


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
