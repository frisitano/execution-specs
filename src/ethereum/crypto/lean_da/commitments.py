"""Commit cells and ordered batches using the EIP-8479 domains."""

from typing import Final, Sequence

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
