"""
The LeanDA verification boundary for post-quantum blob transactions.

The updated guest API is an assumed external dependency. Transaction claims
must cover every referenced root under the fixed guest identity; native
block validation must verify the corresponding recursive aggregate.
Missing guest code is unavailable, not an invalid-proof verdict.
"""

from typing import Sequence

from ethereum_types.bytes import Bytes32

from ethereum.crypto import lean_da
from ethereum.exceptions import EthereumException, InvalidBlock

from .transactions import BlobTransaction, Transaction
from .transactions.frame_transaction import (
    FrameMode,
    FrameTransaction,
    StrippedProof,
)
from .vm.protocol_verifiers import LEANDA_VERIFIER_ADDRESS


class DataAvailabilityProofUnavailable(EthereumException):
    """The LeanDA claims cannot yet be validated by this implementation."""


def validate_blob_dependencies(tx: FrameTransaction) -> None:
    """Require a supported LeanDA verifier before accepting blob execution."""
    claims = [
        frame
        for frame in tx.frames
        if frame.mode == FrameMode.PROOF
        and frame.to == LEANDA_VERIFIER_ADDRESS
    ]
    if not tx.blob_commitments and not claims:
        return
    try:
        profile = lean_da.backend()
    except lean_da.LeanDAUnavailable as exc:
        raise DataAvailabilityProofUnavailable from exc
    declared = set()
    for frame in claims:
        if not isinstance(frame.data, StrippedProof):
            raise InvalidBlock(
                "LeanDA requires an aggregate-backed root claim"
            )
        if (
            len(frame.data.claim) != 64
            or frame.data.claim[:32] != profile.verification_key_hash
        ):
            raise InvalidBlock("wrong LeanDA root claim or guest key")
        declared.add(frame.data.claim[32:])
    if not set(tx.blob_commitments).issubset(declared):
        raise InvalidBlock("missing transaction LeanDA dependencies")


def validate_payload_blob_commitments(
    transactions: Sequence[Transaction], blob_commitments: Sequence[Bytes32]
) -> None:
    """
    Check the authenticated consensus bid's full root collection.

    This is the experimental Engine boundary, not an ordered versioned-hash
    comparison. Execution and dependency-proof validation remain required.
    """
    if any(len(root) != 32 for root in blob_commitments):
        raise InvalidBlock("invalid payload blob commitment width")
    for tx in transactions:
        if isinstance(tx, BlobTransaction):
            raise InvalidBlock(
                "legacy KZG transaction in post-quantum payload"
            )
        if isinstance(tx, FrameTransaction):
            if len(tx.blob_commitments) > 6:
                raise InvalidBlock("too many blob references")
            referenced = list(tx.blob_commitments)
            for frame in tx.frames:
                if (
                    frame.mode == FrameMode.PROOF
                    and frame.to == LEANDA_VERIFIER_ADDRESS
                ):
                    if (
                        not isinstance(frame.data, StrippedProof)
                        or len(frame.data.claim) != 64
                    ):
                        raise InvalidBlock("malformed LeanDA dependency")
                    referenced.append(Bytes32(frame.data.claim[32:]))
            if any(root not in blob_commitments for root in referenced):
                raise InvalidBlock(
                    "transaction root is absent from the authenticated bid"
                )


class BlobCommitmentsUnavailable(EthereumException):
    """The authenticated consensus bid roots are unavailable."""


def requires_blob_context(tx: FrameTransaction) -> bool:
    """Require bid roots for both blob references and extra LeanDA claims."""
    return bool(tx.blob_commitments) or any(
        frame.mode == FrameMode.PROOF and frame.to == LEANDA_VERIFIER_ADDRESS
        for frame in tx.frames
    )
