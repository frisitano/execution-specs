"""Exercise the assumed guest API with explicit test-only fixtures."""

from dataclasses import replace
from typing import Any, NoReturn, Sequence

import pytest
from ethereum_types.bytes import Bytes, Bytes32
from ethereum_types.numeric import U64, U256, Uint

from ethereum.crypto import aggregation, lean_da
from ethereum.crypto.hash import keccak256
from ethereum.exceptions import (
    EthereumException,
    InvalidBlock,
    ValidationUnavailable,
)
from ethereum.forks.bogota.blocks import Header
from ethereum.forks.bogota.data_availability import (
    DataAvailabilityProofUnavailable,
    validate_blob_dependencies,
    validate_payload_blob_commitments,
)
from ethereum.forks.bogota.dependency_proof import (
    AggregationDependency,
    block_dependencies,
    get_deps_hash,
    validate_dependency_proof,
)
from ethereum.forks.bogota.transactions.frame_transaction import (
    Frame,
    FrameFlag,
    FrameMode,
    FrameTransaction,
    GasLimits,
    StrippedProof,
    TransactionFees,
    validate_frame_transaction,
)
from ethereum.forks.bogota.vm.protocol_verifiers import LEANDA_VERIFIER_ADDRESS
from ethereum.state import Address

KEY = Bytes32(b"\x42" * 32)
ROOT = Bytes32(b"\x11" * 32)
WITNESS = Bytes(b"TEST ONLY assumed guest fixture; not a STARK")


class FixtureVerifier:
    """Allow exact fixtures only; this provides no cryptographic evidence."""

    verification_key_hash = KEY
    verification_gas = 12345  # Test profile, not a proposed consensus cost.

    def verify_batch(self, public_input_hash, key_hash, witness):
        """Match only the registered batch statement and fixture bytes."""
        return (public_input_hash, key_hash, witness) == (
            lean_da.batch_public_input_hash([ROOT]),
            KEY,
            WITNESS,
        )

    def verify_aggregate(self, claims, witness):
        """Match only the registered root claim and aggregate fixture."""
        return list(claims) == [(0x12, ROOT, KEY)] and witness == WITNESS


@pytest.fixture
def guest_api(mock_leanda):
    """Mock verifier operations for this test, then restore them."""
    api = FixtureVerifier()
    mock_leanda(api)
    return api


def transaction(roots=(ROOT,), claims=(ROOT,), key=KEY):
    """Construct native aggregate-backed root claims."""
    frames = tuple(
        Frame(
            mode=FrameMode.PROOF,
            flags=FrameFlag(0),
            to=LEANDA_VERIFIER_ADDRESS,
            gas_limits=GasLimits(execution=U64(12445), state=U64(0)),
            value=U256(0),
            data=StrippedProof(claim=Bytes(key + root), proof_length=Uint(0)),
        )
        for root in claims
    )
    return FrameTransaction(
        chain_id=U64(1),
        nonce_keys=(),
        nonce=U256(0),
        sender=Address(b"\x22" * 20),
        frames=frames,
        fees=TransactionFees(
            max_fee=Uint(10**18), max_priority_fee_per_gas=Uint(0)
        ),
        blob_commitments=roots,
    )


def header(tx, proof):
    """Commit a native header to the claim set and received proof."""
    fields = dict.fromkeys(Header.__dataclass_fields__, None)
    return replace(
        Header(**fields),
        block_deps_hash=get_deps_hash(block_dependencies([tx])),
        dependency_proof_hash=keccak256(proof),
    )


def test_batch_public_input_is_proposal_encoding():
    """Check count, order, domains and the complete challenge seed."""
    encoded = (1).to_bytes(8, "little") + ROOT
    expected = keccak256(b"\x14\x00\x00\x00" + encoded) + keccak256(
        b"\x15\x00\x00\x00" + encoded
    )
    assert lean_da.batch_public_input([ROOT]) == expected
    assert lean_da.batch_public_input_hash([ROOT]) == keccak256(
        b"\x16\x00\x00\x00" + expected
    )
    other = Bytes32(b"\x33" * 32)
    assert lean_da.batch_public_input(
        [ROOT, other]
    ) != lean_da.batch_public_input([other, ROOT])
    assert lean_da.batch_public_input([ROOT]) != lean_da.batch_public_input(
        [ROOT, ROOT]
    )


def test_assumed_api_batch_identity_and_statement_binding(guest_api):
    """Reject changed roots, guest identity and proof bytes."""
    assert lean_da.verify_batch([ROOT], KEY, WITNESS)
    assert not lean_da.verify_batch([ROOT], Bytes32(bytes(32)), WITNESS)
    assert not lean_da.verify_batch([Bytes32(bytes(32))], KEY, WITNESS)
    assert not lean_da.verify_batch([ROOT], KEY, WITNESS + b"x")
    assert not lean_da.verify_batch([], KEY, WITNESS)


def test_native_root_claims_and_aggregate_coverage(guest_api):
    """Require complete, bid-bound claims and a valid aggregate result."""
    tx = transaction(roots=(ROOT, ROOT), claims=(ROOT, ROOT))
    validate_frame_transaction(tx)
    validate_blob_dependencies(tx)
    validate_payload_blob_commitments([tx], [ROOT])
    assert block_dependencies([tx, tx]) == [
        AggregationDependency(Uint(0x12), ROOT, KEY)
    ]
    assert get_deps_hash(block_dependencies([tx])) == keccak256(
        (0x12).to_bytes(32, "big") + ROOT + KEY
    )
    validate_dependency_proof(header(tx, WITNESS), [tx], WITNESS)
    for proof in [Bytes(b""), Bytes(WITNESS + b"x")]:
        with pytest.raises(InvalidBlock):
            validate_dependency_proof(header(tx, proof), [tx], proof)
    with pytest.raises(InvalidBlock):
        validate_blob_dependencies(transaction(claims=()))
    with pytest.raises(InvalidBlock):
        validate_blob_dependencies(transaction(key=Bytes32(b"\x99" * 32)))
    with pytest.raises(InvalidBlock):
        validate_payload_blob_commitments([transaction(roots=())], [])


def test_unavailable_api_never_accepts(monkeypatch):
    """Keep missing guest bindings unavailable."""
    with pytest.raises(lean_da.LeanDAUnavailable):
        lean_da.verify_batch([ROOT], KEY, WITNESS)


def unreachable(*_args: object) -> NoReturn:
    """Fail the test when a guarded operation is reached."""
    raise AssertionError("operation must not be reached")


@pytest.mark.parametrize("roots", [[], [b"\x00" * 31], [ROOT, b"\x00" * 33]])
def test_malformed_roots_are_rejected_before_the_key(
    monkeypatch: pytest.MonkeyPatch, roots: Sequence[Any]
) -> None:
    """Reject a malformed root list without reading the guest key."""
    monkeypatch.setattr(lean_da.verifier, "verification_key_hash", unreachable)
    monkeypatch.setattr(lean_da.verifier, "verify_batch", unreachable)
    assert lean_da.verify_batch(roots, KEY, WITNESS) is False


@pytest.mark.parametrize(
    "unavailable",
    [
        lean_da.LeanDAUnavailable,
        aggregation.AggregateProofUnavailable,
        DataAvailabilityProofUnavailable,
    ],
)
def test_unavailable_is_not_a_validity_verdict(
    unavailable: type[Exception],
) -> None:
    """Keep missing integrations outside the expected exceptions."""
    assert issubclass(unavailable, ValidationUnavailable)
    assert not issubclass(unavailable, EthereumException)


def test_empty_proof_with_a_dependency_is_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject a committed empty proof without calling the verifier."""
    monkeypatch.setattr(aggregation, "verify", unreachable)
    tx, proof = transaction(), Bytes(b"")
    assert len(block_dependencies([tx])) == 1
    with pytest.raises(InvalidBlock, match="^empty dependency proof$"):
        validate_dependency_proof(header(tx, proof), [tx], proof)


def test_zero_root_is_literal_and_budget_is_enforced(guest_api):
    """Keep zero data hashes literal and reject insufficient verifier gas."""
    from ethereum.forks.bogota.exceptions import InvalidFrameError
    from ethereum.forks.bogota.transactions.frame_transaction import (
        resolve_claim,
    )

    zero = Bytes32(bytes(32))
    tx = transaction(roots=(zero,), claims=(zero,))
    validate_blob_dependencies(tx)
    assert block_dependencies([tx])[0].data_hash == zero
    assert resolve_claim(tx.frames[0], Bytes32(b"\xff" * 32))[1] == zero
    frame = replace(
        tx.frames[0], gas_limits=GasLimits(execution=U64(12444), state=U64(0))
    )
    with pytest.raises(InvalidFrameError):
        validate_frame_transaction(replace(tx, frames=(frame,)))


def test_mixed_claims_are_exact_and_boolean(guest_api):
    """Send both namespaces to one verifier and reject non-boolean success."""
    from ethereum.forks.bogota.vm.protocol_verifiers import (
        LEANSPHINCS_VERIFIER_ADDRESS,
    )

    tx = transaction()
    signature = replace(
        tx.frames[0],
        to=LEANSPHINCS_VERIFIER_ADDRESS,
        data=StrippedProof(claim=Bytes(KEY + ROOT), proof_length=Uint(7740)),
    )
    tx = replace(tx, frames=(signature, *tx.frames))
    recorded = []

    def verify(claims, proof):
        recorded.append(list(claims))
        return True

    guest_api.verify_aggregate = verify
    validate_dependency_proof(header(tx, WITNESS), [tx], WITNESS)
    assert recorded == [[(0x10, ROOT, KEY), (0x12, ROOT, KEY)]]
    for result in (False, 1):
        guest_api.verify_aggregate = (
            lambda _claims, _proof, value=result: value
        )
        with pytest.raises(InvalidBlock):
            validate_dependency_proof(header(tx, WITNESS), [tx], WITNESS)


def test_unimplemented_operations_never_accept():
    """Require real integration for every production proof operation."""
    for operation, args in (
        (lean_da.verifier.verification_key_hash, ()),
        (lean_da.verifier.verification_gas, ()),
        (lean_da.verifier.verify_batch, (ROOT, KEY, WITNESS)),
    ):
        with pytest.raises(lean_da.LeanDAUnavailable):
            operation(*args)
    with pytest.raises(aggregation.AggregateProofUnavailable):
        aggregation.verify([(0x12, ROOT, KEY)], WITNESS)


def test_dependency_collector_preserves_generic_claims(monkeypatch):
    """Keep a future scheme's zero data literal through collection."""
    from ethereum.forks.bogota.vm.protocol_verifiers import AGGREGATION_SCHEMES

    target = Address(b"\x77" * 20)
    monkeypatch.setitem(AGGREGATION_SCHEMES, target, 0x99)
    tx = transaction(roots=(), claims=(Bytes32(bytes(32)),))
    tx = replace(tx, frames=(replace(tx.frames[0], to=target),))
    expected = AggregationDependency(Uint(0x99), Bytes32(bytes(32)), KEY)
    assert block_dependencies([tx, tx]) == [expected]
    recorded = []

    def verify(claims, proof):
        recorded.append((claims, proof))
        return True

    monkeypatch.setattr(aggregation, "verify_recursive", verify)
    validate_dependency_proof(header(tx, WITNESS), [tx], WITNESS)
    assert recorded == [([(0x99, bytes(32), KEY)], WITNESS)]
