"""
EIP-8288 rules that block fixtures cannot express: the stable `tx-id` of a
frame transaction, and a block whose dependency proof was not received.
"""

from dataclasses import replace

import pytest
from ethereum_rlp import rlp
from ethereum_types.bytes import Bytes, Bytes0
from ethereum_types.numeric import U64, U256, Uint

from ethereum.crypto.hash import Hash32, keccak256
from ethereum.exceptions import InvalidBlock
from ethereum.forks.bogota.blocks import Header
from ethereum.forks.bogota.dependency_proof import (
    DependencyProofUnavailable,
    block_dependencies,
    get_deps_hash,
    validate_dependency_proof,
)
from ethereum.forks.bogota.transactions import get_transaction_hash
from ethereum.forks.bogota.transactions.frame_transaction import (
    Frame,
    FrameFlag,
    FrameMode,
    FrameTransaction,
    GasLimits,
    StrippedProof,
    TransactionFees,
    compute_frame_transaction_id,
)
from ethereum.forks.bogota.vm.protocol_verifiers import (
    LEANSPHINCS_VERIFIER_ADDRESS,
)
from ethereum.state import Address

NO_FLAGS = FrameFlag(0)
CLAIM = Bytes(b"\x01" * 32 + b"\x02" * 32)
PROOF = Bytes(b"\x03" * 7740)


def proof_frame(
    data: Bytes | StrippedProof, flags: FrameFlag = NO_FLAGS
) -> Frame:
    """Return a leanSPHINCS proof frame carrying `data`."""
    return Frame(
        mode=FrameMode.PROOF,
        flags=flags,
        to=LEANSPHINCS_VERIFIER_ADDRESS,
        gas_limits=GasLimits(execution=U64(13300), state=U64(0)),
        value=U256(0),
        data=data,
    )


def frame_tx(*frames: Frame) -> FrameTransaction:
    """Return a frame transaction with `frames`, then a `SENDER` frame."""
    sender = Frame(
        mode=FrameMode.SENDER,
        flags=FrameFlag(0),
        to=Bytes0(b""),
        gas_limits=GasLimits(execution=U64(21000), state=U64(0)),
        value=U256(0),
        data=Bytes(b""),
    )
    return FrameTransaction(
        chain_id=U64(1),
        nonce_keys=(),
        nonce=U256(0),
        sender=Address(b"\x04" * 20),
        frames=(*frames, sender),
        fees=TransactionFees(
            max_fee=Uint(10**18), max_priority_fee_per_gas=Uint(1)
        ),
        blob_commitments=(),
    )


def test_tx_id_ignores_stripping() -> None:
    """
    Identify a frame transaction by the same `tx-id` whether its
    aggregatable proofs are inline or stripped.
    """
    inline = frame_tx(proof_frame(CLAIM + PROOF))
    stripped = frame_tx(
        proof_frame(StrippedProof(claim=CLAIM, proof_length=Uint(7740)))
    )
    stripped_id = keccak256(b"\x06" + rlp.encode(stripped))
    assert compute_frame_transaction_id(inline) == stripped_id
    assert compute_frame_transaction_id(stripped) == stripped_id
    assert get_transaction_hash(b"\x06" + rlp.encode(inline)) == stripped_id


def test_tx_id_keeps_other_proofs() -> None:
    """
    Hash a transaction whose proofs are not aggregatable as encoded:
    claims targeting other verifiers retain their inline proofs.
    """
    tx = frame_tx(
        replace(proof_frame(CLAIM + PROOF), to=Address(b"\x11" * 20))
    )
    encoded = b"\x06" + rlp.encode(tx)
    assert compute_frame_transaction_id(tx) == keccak256(encoded)


def header(tx: FrameTransaction, proof_hash: Hash32) -> Header:
    """Return a header committing to `tx`'s stripped claims."""
    fields = dict.fromkeys(Header.__dataclass_fields__, None)
    return replace(
        Header(**fields),  # type: ignore[arg-type]
        block_deps_hash=get_deps_hash(block_dependencies([tx])),
        dependency_proof_hash=proof_hash,
    )


def test_unavailable_dependency_proof() -> None:
    """
    Reach no verdict on a block stripping a frame whose committed proof
    was not received, but reject one committing to the empty proof.
    """
    tx = frame_tx(
        proof_frame(StrippedProof(claim=CLAIM, proof_length=Uint(7740)))
    )
    with pytest.raises(DependencyProofUnavailable):
        validate_dependency_proof(header(tx, keccak256(b"proof")), [tx], None)
    with pytest.raises(InvalidBlock):
        validate_dependency_proof(header(tx, keccak256(b"")), [tx], None)


def test_no_proof_needed_without_stripping() -> None:
    """Accept a block stripping nothing without receiving a proof."""
    tx = frame_tx(proof_frame(CLAIM + PROOF))
    validate_dependency_proof(header(tx, keccak256(b"")), [tx], None)


def test_framework_and_native_identifiers_match() -> None:
    """Match native identifiers for inline and stripped framework frames."""
    from execution_testing import EOA, LeanSphincsKey, Transaction
    from execution_testing import Frame as TestFrame
    from execution_testing.forks import Bogota

    sender = EOA(key=bytes([1]) * 32)
    signer = LeanSphincsKey(bytes([7]) * 32)
    inline = Transaction(
        sender=sender,
        frames=[
            TestFrame.proof(sender),
            TestFrame.proof(signer),
            TestFrame.verify(),
            TestFrame.sender(target=Address(b"\x11" * 20)),
        ],
    ).resolve_frames(Bogota)
    inline.sign()
    stripped = inline.model_copy(
        update={
            "frames": [
                frame.copy(strip=True)
                if frame.target == signer.proof_verifier
                else frame
                for frame in inline.frames
            ]
        }
    )
    assert inline.hash == stripped.hash
    assert bytes(inline.hash) == get_transaction_hash(Bytes(inline.rlp()))
    assert bytes(stripped.hash) == get_transaction_hash(Bytes(stripped.rlp()))


@pytest.mark.parametrize("strip", [False, True])
def test_fixture_transaction_id_uses_model_encoding(monkeypatch, strip):
    """Preserve native identity without decoding the fixture's encoding."""
    import ethereum_rlp
    from execution_testing import EOA
    from execution_testing import Frame as FixtureFrame
    from execution_testing import Transaction as FixtureTransaction

    tx = FixtureTransaction(
        sender=EOA(key=1),
        frames=[
            FixtureFrame(
                mode=3,
                target=0x81A3,
                data=CLAIM + PROOF,
                strip=strip,
            ),
            FixtureFrame.verify(),
        ],
        prove_sender=False,
    )
    expected = get_transaction_hash(bytes(tx.rlp()))

    def reject_decode(*_):
        raise AssertionError("transaction ID must use model encoding")

    monkeypatch.setattr(ethereum_rlp, "decode", reject_decode)
    monkeypatch.setattr(ethereum_rlp, "decode_to", reject_decode)
    assert tx.hash == expected
