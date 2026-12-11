"""
Reference LeanDA guest for the original EIP-8479 batch statement.

The batch commitment and challenge seed hash the count-prefixed ordered root
list under separate domains. The verifier derives the public challenges; the
guest binds its private blobs to the commitment and checks both relations.
This is executable reference code, not a leanVM compiler or STARK backend.
"""

from dataclasses import dataclass
from typing import Sequence, Tuple, final

from ethereum_types.bytes import Bytes, Bytes32

from ethereum.crypto.hash import keccak256
from ethereum.crypto.lean_da import commitments
from ethereum.crypto.lean_da.reed_solomon import verify_reed_solomon_relation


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


def derive_public_input(roots: Sequence[Bytes32]) -> PublicInput:
    """Derive the verifier's commitment and challenges from the root list."""
    encoded = commitments.encode_blob_commitments(roots)
    commitment = keccak256(commitments.BATCH_DOMAIN + encoded)
    seed = keccak256(commitments.CHALLENGE_DOMAIN + encoded)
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
    roots = [commitments.compute_blob_commitment(blob) for blob in blobs]
    if (
        commitments.compute_batch_commitment(roots)
        != public_input.blob_batch_commitment
    ):
        raise ValueError("guest blobs do not match the batch")
    for blob in blobs:
        for challenge in public_input.reed_solomon_challenges:
            if not verify_reed_solomon_relation(blob, challenge):
                raise ValueError("invalid Reed-Solomon relation")
    return True
