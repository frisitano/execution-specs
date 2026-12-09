"""
Experimental PQ PeerDAS execution-validation overlay.

Apply only in an isolated proof of concept. This module does not activate a
fork or replace the Bogota state transition. Its modern frame projection is
for canonical encoding and introspection, never for ordinary KZG execution.
The dependency-frame extension follows the proposal's pinned EIP-8288,
not the incompatible, unmerged proof-frame aggregation update.
"""

from dataclasses import dataclass
from typing import Callable, cast, final

from ethereum_rlp import rlp
from ethereum_types.bytes import Bytes, Bytes0, Bytes32
from ethereum_types.numeric import U64, U256, Uint

from ethereum.crypto.pq_peerdas import public_input, width

from .fork_types import Address
from .transactions.frame_transaction import (
    Frame,
    FrameFlag,
    FrameMode,
    FrameTransaction,
    GasLimits,
    TransactionFees,
    compute_frame_signature_hash,
    compute_frame_transaction_hash,
)

SCHEME = 0x12
MAX_BLOBS = 6
GAS_PER_BLOB = 131072
# PoC-only assignment; PR7 does not assign LeanDA dependency verification gas.
POC_DEPENDENCY_GAS = 30000
Dependency = tuple[int, bytes, bytes]
Verifier = Callable[[bytes, bytes, bytes], bool]


@final
@dataclass(frozen=True)
class BlobTransaction:
    """
    Carry the modern frame envelope with full roots in its final field.

    `encoding` is a serialization projection: its final field contains
    commitments, despite the baseline field name. Never pass it to the
    baseline transaction validator or executor. No separate signatures
    field is invented; leading PROOF frames bind the canonical hash.
    """

    encoding: FrameTransaction

    @property
    def blob_commitments(self) -> tuple[bytes, ...]:
        """Return full roots, preserving transaction order."""
        return tuple(bytes(x) for x in self.encoding.blob_versioned_hashes)

    def signature_hash(self) -> bytes:
        """Bind full roots and their order using modern proof elision."""
        return bytes(compute_frame_signature_hash(self.encoding))

    def transaction_hash(self) -> bytes:
        """Bind the signature hash and proof-frame witness hashes."""
        return bytes(compute_frame_transaction_hash(self.encoding))

    def wire_bytes(self) -> bytes:
        """Encode the proposal's modernized RLP transaction overlay."""
        return b"\x06" + rlp.encode(self.encoding)

    def blobhash(self, index: int) -> bytes:
        """Return the versioned hash or the EVM out-of-range zero word."""
        if not 0 <= index < len(self.blob_commitments):
            return bytes(32)
        return b"\x02" + self.blob_commitments[index][1:]

    def blob_gas(self) -> int:
        """Charge by transaction references, including repeated roots."""
        return len(self.blob_commitments) * GAS_PER_BLOB


@final
@dataclass(frozen=True)
class BlobFrameWire:
    """Decode modern frame fields while admitting the dependency mode."""

    mode: Uint
    flags: Uint
    to: Bytes0 | Address
    gas_limits: GasLimits
    value: U256
    data: Bytes


@final
@dataclass(frozen=True)
class BlobEnvelopeWire:
    """Decode the modern RLP envelope with full fixed-width roots."""

    chain_id: U64
    nonce_keys: tuple[U256, ...]
    nonce: U256
    sender: Address
    frames: tuple[BlobFrameWire, ...]
    fees: TransactionFees
    blob_commitments: tuple[Bytes32, ...]


def decode_blob_transaction(data: bytes) -> BlobTransaction:
    """
    Decode the bounded experimental wire format before payload validation.

    This checks the overlay's envelope, not account authorization or full
    frame-execution validity. The standard KZG decoder is never invoked.
    """
    if (
        not isinstance(data, bytes)
        or len(data) > 1048576
        or data[:1] != b"\x06"
    ):
        raise ValueError("unsupported or oversized PQ transaction")
    envelope = rlp.decode_to(BlobEnvelopeWire, Bytes(data[1:]))
    if envelope.nonce_keys or envelope.nonce >= U256(U64.MAX_VALUE):
        raise ValueError("unsupported nonce")
    if not 1 <= len(envelope.frames) <= 64:
        raise ValueError("frame count")
    if len(envelope.blob_commitments) > MAX_BLOBS:
        raise ValueError("too many transaction blobs")
    if envelope.fees.max_fee > Uint(
        U256.MAX_VALUE
    ) or envelope.fees.max_priority_fee_per_gas > Uint(U256.MAX_VALUE):
        raise ValueError("fee cap width")
    frames = []
    for frame in envelope.frames:
        if frame.mode not in (0, 1, 2, 3, 5):
            raise ValueError("unsupported frame mode")
        # The serialization projection admits an extension outside the native
        # enum; it must never enter the baseline validator or executor.
        mode = (
            cast(FrameMode, Uint(5))
            if frame.mode == 5
            else FrameMode(frame.mode)
        )
        frames.append(
            Frame(
                mode,
                FrameFlag(frame.flags),
                frame.to,
                frame.gas_limits,
                frame.value,
                frame.data,
            )
        )
    projection = FrameTransaction(
        envelope.chain_id,
        envelope.nonce_keys,
        envelope.nonce,
        envelope.sender,
        tuple(frames),
        envelope.fees,
        envelope.blob_commitments,
    )
    result = BlobTransaction(projection)
    if result.wire_bytes() != data:
        raise ValueError("noncanonical transaction encoding")
    return result


def dependencies(tx: BlobTransaction, key: bytes) -> tuple[Dependency, ...]:
    """Parse canonical mode-five dependencies and require every blob root."""
    width(key, 32)
    roots = tx.blob_commitments
    if len(roots) > MAX_BLOBS:
        raise ValueError("too many transaction blobs")
    for commitment in roots:
        width(commitment, 32)
    result = set()
    for i, frame in enumerate(tx.encoding.frames):
        if frame.mode != 5:
            continue
        if (
            len(frame.to) != 0
            or frame.flags
            or frame.value
            or frame.gas_limits.state
            or (i and tx.encoding.frames[i - 1].flags & FrameFlag.ATOMIC_BATCH)
        ):
            raise ValueError("invalid dependency frame context")
        data = bytes(frame.data)
        if not data or len(data) % 96 or len(data) > 256 * 96:
            raise ValueError("invalid dependency encoding")
        if frame.gas_limits.execution != POC_DEPENDENCY_GAS * (
            len(data) // 96
        ):
            raise ValueError("experimental dependency gas budget")
        for offset in range(0, len(data), 96):
            triple = data[offset : offset + 96]
            if triple[:31] != bytes(31) or triple[31] != SCHEME:
                raise ValueError("unsupported dependency scheme")
            commitment, verification_key = triple[32:64], triple[64:96]
            if verification_key != key:
                raise ValueError("wrong guest key")
            if commitment == bytes(32):
                raise ValueError("zero-root sentinel is unsupported")
            if commitment not in roots:
                raise ValueError("dependency references an undeclared blob")
            result.add((SCHEME, commitment, key))
    required = {(SCHEME, commitment, key) for commitment in roots}
    if result != required:
        raise ValueError("missing blob dependency")
    return tuple(sorted(result))


@final
@dataclass(frozen=True)
class BatchProof:
    """Carry an ordered batch and an externally verified guest witness."""

    roots: tuple[bytes, ...]
    key: bytes
    witness: bytes


def validate_payload(
    transactions: tuple[BlobTransaction, ...],
    commitments: tuple[bytes, ...],
    batches: tuple[BatchProof, ...],
    key: bytes,
    verifier: Verifier,
    *,
    max_blobs: int,
    max_blob_gas: int,
) -> tuple[Dependency, ...]:
    """
    Validate the PQ payload seam, without claiming full block validity.

    The caller must authenticate the bid before supplying its roots. The
    verifier must authenticate the named program, expected public-input
    digest and successful guest result. Signature/account authorization,
    frame execution, recursive block proof and fee settlement are separate.
    An unavailable proof or unsupported key must reject, never defer VALID.
    """
    width(key, 32)
    if (
        len(commitments) > max_blobs
        or len(commitments) * GAS_PER_BLOB > max_blob_gas
    ):
        raise ValueError("block blob limit")
    for commitment in commitments:
        width(commitment, 32)
    if len(set(commitments)) != len(commitments):
        raise ValueError("duplicate bid commitments")
    required: set[Dependency] = set()
    for tx in transactions:
        if not isinstance(tx, BlobTransaction):
            raise ValueError("legacy blob transaction after fork")
        required.update(dependencies(tx, key))
        if not set(tx.blob_commitments) <= set(commitments):
            raise ValueError("missing payload commitment")
    if sum(tx.blob_gas() for tx in transactions) > max_blob_gas:
        raise ValueError("transaction-reference blob gas limit")
    covered: set[Dependency] = set()
    for batch in batches:
        if (
            not batch.roots
            or batch.key != key
            or not batch.witness
            or len(batch.witness) > 1048576
        ):
            raise ValueError("unavailable or unsupported batch proof")
        # This PoC's wrapper policy forbids duplicate claims in one batch.
        if len(set(batch.roots)) != len(batch.roots):
            raise ValueError("duplicate wrapper claim")
        if not verifier(public_input(batch.roots), key, batch.witness):
            raise ValueError("invalid guest proof")
        covered.update((SCHEME, commitment, key) for commitment in batch.roots)
    if not required <= covered:
        raise ValueError("uncovered dependency")
    return tuple(sorted(required))
