"""
The block's dependency proof, introduced in [EIP-8288].

A block may strip the proofs of its aggregatable [`PROOF`][p] frames (see
[`is_aggregatable`][ia]), leaving each frame's claim and proof length. One
recursive STARK, the dependency proof, then proves the stripped frames'
claims. The proof is in neither the block header nor the block body: it
travels in the execution payload, and the header commits to it through
`dependency_proof_hash`, next to `block_deps_hash`, the digest of the
stripped claims that the proof's public statement is.

[EIP-8288]: https://eips.ethereum.org/EIPS/eip-8288
[p]: ref:ethereum.forks.bogota.transactions.frame_transaction.FrameMode.PROOF
[ia]: ref:ethereum.forks.bogota.transactions.frame_transaction.is_aggregatable
"""  # noqa: E501

from dataclasses import dataclass
from typing import Final, List, Optional, Sequence, final

from ethereum_types.bytes import Bytes, Bytes32
from ethereum_types.numeric import Uint, ulen

from ethereum.crypto import lean_da, lean_sphincs
from ethereum.crypto.hash import Hash32, keccak256
from ethereum.exceptions import EthereumException, InvalidBlock

from .blocks import Header
from .transactions import Transaction
from .transactions.frame_transaction import (
    FrameTransaction,
    compute_frame_signature_hash,
    frame_claim,
    is_stripped,
)
from .vm.protocol_verifiers import LEANDA_VERIFIER_ADDRESS

LEANDA_SCHEME: Final[Uint] = Uint(0x12)

LEANSPHINCS_SCHEME: Final[Uint] = Uint(0x10)
"""
Scheme of an inherited leanSPHINCS dependency.
"""

MAX_DEPENDENCY_PROOF_BYTES: Final[Uint] = Uint(1048576)
"""
Maximum length of a dependency proof. The proof is not part of the RLP
block, so the block size limit of [EIP-7934] does not cover it.

[EIP-7934]: https://eips.ethereum.org/EIPS/eip-7934
"""

MAX_AGGREGATED_DEPS: Final[Uint] = Uint(87381)
"""
Maximum number of dependencies a block's dependency proof proves.
[EIP-8288] fixes it with the aggregation circuit; this provisional value
is `MAX_RLP_BLOCK_SIZE // 96`, which the block size limit and the gas a
stripped frame budgets keep out of reach.

[EIP-8288]: https://eips.ethereum.org/EIPS/eip-8288
"""


@final
@dataclass(frozen=True, order=True)
class AggregationDependency:
    """
    A signature or LeanDA root claim required by the block.

    The updated guest establishes LeanDA batch-to-root coverage. The
    host supplies the exact canonical claim set to its verifier.

    Dependencies order byte-lexicographically by their encoding, the
    scheme left-padded to 32 bytes followed by the message and the key.
    """

    scheme: Uint
    """
    The dependency scheme: leanSPHINCS or LeanDA.

    [ls]: ref:ethereum.forks.bogota.dependency_proof.LEANSPHINCS_SCHEME
    """

    data_hash: Bytes32
    """
    The signed message or full blob root. A signature's zero message
    resolves to the canonical transaction hash; a LeanDA root is literal.
    """

    verification_key_hash: Bytes32
    """
    The leanSPHINCS public key or the pinned LeanDA guest-key hash.
    """


class DependencyProofUnavailable(EthereumException):  # noqa N818
    """
    The block commits to a non-empty dependency proof that was not
    received with it. The block is not invalid: it cannot be validated.
    """


def block_dependencies(
    transactions: Sequence[Transaction],
) -> List[AggregationDependency]:
    """
    Return the dependencies of the stripped proof frames of a block's
    transactions, deduplicated and sorted.
    """
    dependencies = set()
    for tx in transactions:
        if not isinstance(tx, FrameTransaction):
            continue
        for frame in tx.frames:
            if not is_stripped(frame):
                continue
            claim = frame_claim(frame)
            msg = Bytes32(claim[32:64])
            is_da = frame.to == LEANDA_VERIFIER_ADDRESS
            if not is_da and msg == Bytes32(b"\x00" * 32):
                msg = compute_frame_signature_hash(tx)
            dependencies.add(
                AggregationDependency(
                    scheme=LEANDA_SCHEME if is_da else LEANSPHINCS_SCHEME,
                    data_hash=msg,
                    verification_key_hash=Bytes32(claim[0:32]),
                )
            )
    return sorted(dependencies)


def get_deps_hash(dependencies: Sequence[AggregationDependency]) -> Hash32:
    """
    Compute the digest of a canonical list of dependencies, the public
    statement of the dependency proof.

    Hash canonical entries: scheme as a big-endian word, full data
    hash and guest-key hash. This explicitly extends the baseline's
    signature-only digest to separate LeanDA and signature namespaces.
    The empty list hashes to `keccak256(b"")`.

    [EIP-8288]: https://eips.ethereum.org/EIPS/eip-8288
    """
    return keccak256(
        b"".join(
            dependency.scheme.to_be_bytes32()
            + dependency.data_hash
            + dependency.verification_key_hash
            for dependency in dependencies
        )
    )


def validate_dependency_proof(
    header: Header,
    transactions: Sequence[Transaction],
    dependency_proof: Optional[Bytes],
) -> None:
    """
    Check the header's commitments against the block's stripped proof
    frames and the dependency proof received with the block.

    `dependency_proof` is `None` when no proof was received. A block that
    strips nothing needs none; a block whose header commits to the empty
    proof while it strips a frame is invalid whatever it was sent; any
    other block cannot be validated without its proof.
    """
    dependencies = block_dependencies(transactions)
    if header.block_deps_hash != get_deps_hash(dependencies):
        raise InvalidBlock("block deps hash mismatch")
    if ulen(dependencies) > MAX_AGGREGATED_DEPS:
        raise InvalidBlock("too many block dependencies")

    if dependency_proof is None:
        if dependencies and header.dependency_proof_hash != keccak256(b""):
            raise DependencyProofUnavailable
        dependency_proof = Bytes(b"")

    if ulen(dependency_proof) > MAX_DEPENDENCY_PROOF_BYTES:
        raise InvalidBlock("dependency proof too long")
    if header.dependency_proof_hash != keccak256(dependency_proof):
        raise InvalidBlock("dependency proof hash mismatch")

    if not dependencies:
        if len(dependency_proof) != 0:
            raise InvalidBlock("dependency proof without stripped frames")
    elif any(d.scheme == LEANDA_SCHEME for d in dependencies):
        profile = lean_da.backend()
        if any(
            d.scheme == LEANDA_SCHEME
            and d.verification_key_hash != profile.verification_key_hash
            for d in dependencies
        ):
            raise InvalidBlock("wrong LeanDA guest identity")
        claims = [
            (int(d.scheme), bytes(d.data_hash), bytes(d.verification_key_hash))
            for d in dependencies
        ]
        if profile.verify_aggregate(claims, dependency_proof) is not True:
            raise InvalidBlock("invalid mixed dependency proof")
    elif not lean_sphincs.verify_aggregate(
        [(d.verification_key_hash, d.data_hash) for d in dependencies],
        dependency_proof,
    ):
        raise InvalidBlock("invalid dependency proof")
