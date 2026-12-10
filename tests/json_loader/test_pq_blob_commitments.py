"""Exercise the native transaction encoding and full-root Engine boundary."""

from dataclasses import fields, replace
from unittest.mock import Mock

import pytest
from ethereum_rlp import rlp
from ethereum_types.bytes import Bytes, Bytes0, Bytes32
from ethereum_types.numeric import U64, U256, Uint

from ethereum.exceptions import InvalidBlock
from ethereum.forks.bogota.exceptions import BlobCountExceededError
from ethereum.forks.bogota.fork import validate_payload_blob_commitments
from ethereum.forks.bogota.transactions import decode_transaction
from ethereum.forks.bogota.transactions.frame_transaction import (
    Frame,
    FrameFlag,
    FrameMode,
    FrameTransaction,
    GasLimits,
    TransactionFees,
    compute_frame_signature_hash,
    validate_frame_transaction,
)
from ethereum.forks.bogota.vm.gas import calculate_total_blob_gas
from ethereum.state import Address


def transaction(roots: tuple[Bytes32, ...]) -> FrameTransaction:
    """Construct a native frame transaction with full roots."""
    return FrameTransaction(
        chain_id=U64(1),
        nonce_keys=(),
        nonce=U256(0),
        sender=Address(b"\x11" * 20),
        frames=(
            Frame(
                mode=FrameMode.SENDER,
                flags=FrameFlag(0),
                to=Bytes0(b""),
                gas_limits=GasLimits(execution=U64(21000), state=U64(0)),
                value=U256(0),
                data=Bytes(b""),
            ),
        ),
        fees=TransactionFees(
            max_fee=Uint(10**18), max_priority_fee_per_gas=Uint(1)
        ),
        blob_commitments=roots,
    )


def test_native_wire_and_signature_bind_complete_ordered_roots() -> None:
    """Bind the full first byte and ordering, not only derived identifiers."""
    first, second = Bytes32(b"\x01" * 32), Bytes32(b"\x02" * 32)
    tx = transaction((first, second))
    encoded = b"\x06" + rlp.encode(tx)
    decoded = decode_transaction(Bytes(encoded))
    assert decoded == tx
    assert rlp.decode(encoded[1:])[-1] == [bytes(first), bytes(second)]
    assert compute_frame_signature_hash(tx) != compute_frame_signature_hash(
        replace(tx, blob_commitments=(second, first))
    )
    changed = Bytes32(b"\xff" + first[1:])
    assert compute_frame_signature_hash(tx) != compute_frame_signature_hash(
        replace(tx, blob_commitments=(changed, second))
    )
    assert tx.blob_versioned_hashes[0] == b"\x02" + first[1:]


def test_membership_ignores_bid_order_and_preserves_reference_gas() -> None:
    """Charge every reference, including repeated roots."""
    first, second = Bytes32(b"\x01" * 32), Bytes32(b"\x02" * 32)
    tx = transaction((first, first, second))
    validate_payload_blob_commitments([tx], [second, first])
    assert calculate_total_blob_gas(tx) == 3 * 131072
    with pytest.raises(InvalidBlock):
        validate_payload_blob_commitments([tx], [first])
    with pytest.raises(InvalidBlock):
        validate_payload_blob_commitments([tx], [Bytes32(b"\x02" + first[1:])])
    validate_payload_blob_commitments([transaction(())], [])


def test_reference_count_not_unique_root_count() -> None:
    """Reject seven references even when all point at one root."""
    tx = transaction((Bytes32(b"\x42" * 32),) * 7)
    with pytest.raises(InvalidBlock):
        validate_payload_blob_commitments([tx], list(tx.blob_commitments))
    with pytest.raises(BlobCountExceededError):
        validate_frame_transaction(tx)


def test_blob_execution_fails_closed_without_leanda_backend() -> None:
    """Avoid treating signature aggregation as data-availability validity."""
    from ethereum.forks.bogota.data_availability import (
        DataAvailabilityProofUnavailable,
        validate_blob_dependencies,
    )

    validate_blob_dependencies(transaction(()))
    with pytest.raises(DataAvailabilityProofUnavailable):
        validate_blob_dependencies(transaction((Bytes32(b"\x42" * 32),)))


def test_native_body_and_frame_guards_precede_execution() -> None:
    """Enforce bid context at both native execution entry points."""
    from ethereum.forks.bogota import fork, vm
    from ethereum.forks.bogota.data_availability import (
        BlobCommitmentsUnavailable,
        DataAvailabilityProofUnavailable,
    )
    from ethereum.forks.bogota.frame_processing import (
        process_frame_transaction,
    )

    root = Bytes32(b"\x42" * 32)
    tx = transaction((root,))
    # Guard failures must precede reads of state, fees, header or account data.
    env = vm.BlockEnvironment(
        **{
            item.name: Mock(name=item.name)
            for item in fields(vm.BlockEnvironment)
        }
    )
    block = Mock(transactions=(Bytes(b"\x06" + rlp.encode(tx)),))
    with pytest.raises(BlobCommitmentsUnavailable):
        fork.execute_block(block, None, None)
    env.blob_commitments = None
    with pytest.raises(BlobCommitmentsUnavailable):
        fork.apply_body(env, (Bytes(b"\x06" + rlp.encode(tx)),), ())
    with pytest.raises(BlobCommitmentsUnavailable):
        process_frame_transaction(env, vm.BlockOutput(), tx, Uint(0))
    env.blob_commitments = ()
    with pytest.raises(InvalidBlock):
        fork.apply_body(env, (Bytes(b"\x06" + rlp.encode(tx)),), ())
    with pytest.raises(InvalidBlock):
        process_frame_transaction(env, vm.BlockOutput(), tx, Uint(0))
    env.blob_commitments = (root,)
    with pytest.raises(DataAvailabilityProofUnavailable):
        process_frame_transaction(env, vm.BlockOutput(), tx, Uint(0))
