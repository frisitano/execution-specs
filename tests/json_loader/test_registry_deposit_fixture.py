"""Exercise the opt-in registry transition with reviewed runtime artifacts."""

import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from typing import Any

import pytest
from ethereum_rlp import rlp
from ethereum_types.bytes import Bytes8, Bytes32, Bytes256
from ethereum_types.numeric import U64, U256, Uint
from execution_testing import Address as FixtureAddress
from execution_testing import Alloc, Bytes, Environment, Transaction
from execution_testing.client_clis.clis.execution_specs import (
    ExecutionSpecsTransitionTool,
)
from execution_testing.client_clis.transition_tool import TransitionTool
from execution_testing.evm_tools.t8n import T8N, ForkCache
from execution_testing.forks import (
    Amsterdam,
    Bogota,
    BogotaToIzarAtTime15k,
    Izar,
)
from execution_testing.forks.forks.eips.bogota.eip_8483 import (
    BuilderPQRegistrationRequest,
    ValidatorPQRegistrationRequest,
)
from execution_testing.forks.forks.eips.prague.eip_6110 import DepositRequest
from execution_testing.specs.blockchain import (
    Block as FillerBlock,
)
from execution_testing.specs.blockchain import (
    BlockchainTest,
    apply_new_parent,
)

from ethereum.crypto.hash import keccak256
from ethereum.exceptions import InvalidBlock
from ethereum.fork_criteria import ByBlockNumber
from ethereum.forks.amsterdam.blocks import Block as AmsterdamBlock
from ethereum.forks.amsterdam.fork import BlockChain as AmsterdamChain
from ethereum.forks.bogota import registry_deposit as registry
from ethereum.forks.bogota import vm
from ethereum.forks.bogota.block_access_lists import (
    BlockAccessListBuilder,
    hash_block_access_list,
)
from ethereum.forks.bogota.blocks import Block, Header
from ethereum.forks.bogota.fork import (
    BUILDER_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
    EMPTY_OMMER_HASH,
    SYSTEM_ADDRESS,
    VALIDATOR_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
    apply_body,
    calculate_base_fee_per_gas,
    checked_empty_call,
    cover_validator_registrations,
    state_transition,
)
from ethereum.forks.bogota.requests import (
    DEPOSIT_CONTRACT_ADDRESS,
    compute_requests_hash,
    parse_deposit_requests,
)
from ethereum.forks.bogota.state_tracker import BlockState, extract_block_diff
from ethereum.forks.bogota.transactions import LegacyTransaction
from ethereum.forks.izar import fork as izar_fork
from ethereum.forks.izar import vm as izar_vm
from ethereum.forks.izar.blocks import Log, Receipt
from ethereum.forks.izar.fork import extract_funding_requests
from ethereum.merkle_patricia_trie import root, trie_get, trie_set
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum.state_mpt import (
    State,
    apply_changes_to_state,
    set_account,
    set_storage,
    state_root,
    store_code,
)
from ethereum_spec_tools.forks import Hardfork
from ethereum_spec_tools.registry_replay import (
    BlockContext,
    import_block,
    prepare_block,
)
from ethereum_spec_tools.sync import ForkTracking
from tests.bogota.eip8483_pq_material_registration.helpers import queue_storage

FIXTURES = Path(__file__).parent / "registry_deposit_data"
ZERO = Bytes32(bytes(32))
PARENT = Bytes32(b"\x44" * 32)


def word(value: int) -> Bytes32:
    """Encode a storage word."""
    return Bytes32(value.to_bytes(32, "big"))


def occupied_slot(key: bytes, *, builder: bool = False) -> Bytes32:
    """Derive the registry value slot for a credential key."""
    domain = (
        bytes.fromhex(
            "0977c459a4dd61a1b28031e66b4e0801d3024041173e0fb20d2d8f05b616f198"
        )
        if builder
        else keccak256(b"PQ validator key occupancy")
    )
    application_key = keccak256(domain + key)
    return keccak256(application_key + ZERO)


def writer_slot(writer: Address) -> Bytes32:
    """Derive a registry grant slot."""
    return keccak256(writer.rjust(32, b"\x00") + word(1))


def transaction(
    nonce: int, to: Address, data: bytes, value: int = 0
) -> LegacyTransaction:
    """Sign a chain-one fixture transaction with the EEST default key."""
    tx = Transaction(
        nonce=nonce, to=to, data=data, value=value, gas_limit=3_000_000
    ).with_signature_and_sender()
    return rlp.decode_to(LegacyTransaction, tx.rlp())


@pytest.fixture
def state() -> State:
    """Install actual Bogota system contracts and the reviewed fixture code."""
    pre = State()
    for raw_address, fields in Bogota.pre_allocation_blockchain().items():
        address = Address(bytes(FixtureAddress(raw_address)))
        if address == registry.REGISTRY_ADDRESS:
            continue
        code_hash = store_code(pre, Bytes(fields["code"]))
        set_account(pre, address, Account(Uint(1), U256(0), code_hash))
        for key, value in fields.get("storage", {}).items():
            set_storage(
                pre,
                address,
                word(int(key)),
                U256.from_be_bytes(value)
                if isinstance(value, bytes)
                else U256(value),
            )

    code = bytes.fromhex((FIXTURES / "registry.hex").read_text())
    set_account(
        pre,
        registry.REGISTRY_ADDRESS,
        Account(Uint(1), U256(0), store_code(pre, code)),
    )

    signed = Transaction(gas_limit=21_000).with_signature_and_sender()
    assert signed.sender is not None
    set_account(
        pre,
        Address(signed.sender),
        Account(Uint(0), U256(10**30), EMPTY_CODE_HASH),
    )
    return pre


def environment(pre: State, number: int) -> vm.BlockEnvironment:
    """Start a fresh block over a committed parent state."""
    return vm.BlockEnvironment(
        chain_id=U64(1),
        state=BlockState(pre),
        block_gas_limit=Uint(60_000_000),
        block_hashes=[PARENT],
        coinbase=Address(bytes(20)),
        number=Uint(number),
        base_fee_per_gas=Uint(1),
        time=U256(number),
        prev_randao=ZERO,
        excess_blob_gas=U64(0),
        parent_beacon_block_root=ZERO,
        block_access_list_builder=BlockAccessListBuilder(),
        slot_number=U64(number),
    )


def header(ctx: vm.BlockEnvironment, parent_hash: Bytes32) -> Header:
    """Build the fixture header environment before computing its roots."""
    return Header(
        parent_hash=parent_hash,
        ommers_hash=EMPTY_OMMER_HASH,
        coinbase=ctx.coinbase,
        state_root=ZERO,
        transactions_root=ZERO,
        receipt_root=ZERO,
        bloom=Bytes256(bytes(256)),
        difficulty=Uint(0),
        number=ctx.number,
        gas_limit=ctx.block_gas_limit,
        gas_used=Uint(0),
        timestamp=ctx.time,
        extra_data=b"",
        prev_randao=ctx.prev_randao,
        nonce=Bytes8(bytes(8)),
        base_fee_per_gas=ctx.base_fee_per_gas,
        withdrawals_root=ZERO,
        blob_gas_used=U64(0),
        excess_blob_gas=ctx.excess_blob_gas,
        parent_beacon_block_root=ctx.parent_beacon_block_root,
        requests_hash=ZERO,
        block_access_list_hash=ZERO,
        slot_number=ctx.slot_number,
    )


def grant_system_before_bogota(state: State) -> None:
    """Execute the checked deployment grant before preparing genesis."""
    context = environment(state, 0)
    checked_empty_call(
        context,
        registry.REGISTRY_ADDRESS,
        bytes.fromhex("b5f0d35c")
        + SYSTEM_ADDRESS.rjust(32, b"\x00")
        + word(1),
    )
    apply_changes_to_state(state, extract_block_diff(context.state))
    assert (
        state.get_storage(
            registry.REGISTRY_ADDRESS, writer_slot(SYSTEM_ADDRESS)
        )
        == 1
    )


class OfflineReplay:
    """Build headers locally and import them through sync's fork tracker."""

    def __init__(
        self,
        state: State,
        monkeypatch: pytest.MonkeyPatch,
        *,
        coverage: int = 1,
        cutoff: int = 2,
        grant_system: bool = True,
    ) -> None:
        if grant_system:
            grant_system_before_bogota(state)
        genesis = replace(
            header(environment(state, 0), ZERO), state_root=state_root(state)
        )
        predecessor = rlp.decode_to(
            AmsterdamBlock, rlp.encode(Block(genesis, (), (), ()))
        )
        self.chain = AmsterdamChain([predecessor], state, U64(1))
        forks = [
            Hardfork.by_short_name(name)
            for name in ("amsterdam", "bogota", "izar")
        ]
        for fork, number in zip(forks, (0, coverage, cutoff), strict=True):
            monkeypatch.setattr(
                fork.mod, "FORK_CRITERIA", ByBlockNumber(number)
            )
        self.dispatch = ForkTracking(forks, Uint(0), U256(0))

    def prepare(
        self, transactions: tuple[LegacyTransaction, ...]
    ) -> tuple[Any, Any, Any]:
        """Construct a fixture block and its expected execution receipts."""
        parent = self.chain.blocks[-1].header
        number = int(parent.number) + 1
        return prepare_block(
            self.chain,
            self.dispatch,
            BlockContext(
                timestamp=U256(number),
                slot=U64(number),
                parent_beacon_block_root=word(number + 16),
                prev_randao=ZERO,
                fee_recipient=Address(bytes(20)),
                gas_limit=parent.gas_limit,
            ),
            tuple(rlp.encode(tx) for tx in transactions),
        )

    def import_block(self, block: Any) -> None:
        """Select the fork and apply the same transition used by sync."""
        self.chain = import_block(self.chain, self.dispatch, block)

    def activate_coverage(
        self, transactions: tuple[LegacyTransaction, ...]
    ) -> Any:
        """Import a block through the scheduled Bogota fork."""
        block, output, _ = self.prepare(transactions)
        self.import_block(block)
        assert self.dispatch.active_fork.short_name == "bogota"
        return output


@pytest.mark.parametrize(
    "retired_batch",
    [b"\x00" + bytes(192), b"\x05" + bytes(150), b"\x06" + bytes(108)],
)
def test_transition_rejects_retired_request_commitment(
    state: State, monkeypatch: pytest.MonkeyPatch, retired_batch: bytes
) -> None:
    """Reject retired request hashes without persisting activation changes."""
    replay = OfflineReplay(state, monkeypatch)
    replay.activate_coverage(())
    valid, _, _ = replay.prepare(())
    invalid_header = replace(
        valid.header,
        requests_hash=Bytes32(compute_requests_hash([retired_batch])),
    )
    before = state_root(state)
    with pytest.raises(InvalidBlock):
        replay.import_block(replace(valid, header=invalid_header))
    assert state_root(state) == before
    assert state.get_account_optional(registry.DEPOSIT_ADDRESS) is None
    assert replay.dispatch.active_fork.short_name == "bogota"
    replay.import_block(valid)
    assert replay.dispatch.active_fork.short_name == "izar"
    assert state_root(state) == valid.header.state_root


def test_bogota_requires_parent_system_grant(
    state: State, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject the first Bogota block before a missing grant can be repaired."""
    replay = OfflineReplay(state, monkeypatch, grant_system=False)
    before = state_root(state)
    with pytest.raises(InvalidBlock, match="Missing pre-Bogota"):
        replay.prepare(())
    assert state_root(state) == before


def test_coverage_rejects_prefunding_the_deposit_address(
    state: State, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject a Bogota block that would occupy the future deposit address."""
    replay = OfflineReplay(state, monkeypatch)
    empty, _, _ = replay.prepare(())
    tx = transaction(0, registry.DEPOSIT_ADDRESS, b"", 1)
    before = state_root(state)
    with pytest.raises(InvalidBlock, match="must be absent in Bogota"):
        replay.import_block(replace(empty, transactions=(tx,)))
    assert state_root(state) == before
    assert state.get_account_optional(registry.DEPOSIT_ADDRESS) is None


def test_builder_pending_conflict_rolls_back_coverage(
    state: State, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Discard both dequeues and the earlier validator write on conflict."""
    validator = ValidatorPQRegistrationRequest.from_index(0)
    builder = BuilderPQRegistrationRequest.from_index(0)
    key = validator.pq_data[:40]
    assert key == builder.pq_data
    pending_slot = occupied_slot(key, builder=True)
    set_storage(state, registry.REGISTRY_ADDRESS, pending_slot, U256(2))
    replay = OfflineReplay(state, monkeypatch)
    block, _, _ = replay.prepare(())
    transactions = (
        transaction(
            0,
            VALIDATOR_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
            validator.calldata,
            validator.get_fee(),
        ),
        transaction(
            1,
            BUILDER_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
            builder.calldata,
            builder.get_fee(),
        ),
    )
    before = state_root(state)
    with pytest.raises(InvalidBlock, match="prior registry occupancy"):
        replay.import_block(replace(block, transactions=transactions))
    assert state_root(state) == before
    assert state.get_storage(registry.REGISTRY_ADDRESS, pending_slot) == 2
    assert replay.dispatch.active_fork.short_name == "amsterdam"


@pytest.mark.parametrize("cutoff", [2, 3])
def test_prefork_backlog_stays_fifo(
    state: State, monkeypatch: pytest.MonkeyPatch, cutoff: int
) -> None:
    """Cover at most what the live queues forward before retirement."""
    queues = (
        (ValidatorPQRegistrationRequest, False),
        (BuilderPQRegistrationRequest, True),
    )
    batches = []
    for cls, builder in queues:
        first = cls.from_index(0).with_source_address(FixtureAddress(1))
        last = cls.from_index(1).with_source_address(FixtureAddress(2))
        address = Address(bytes(cls.system_contract_address))
        records = [first] * cls.max_per_block + [last]
        for slot, value in queue_storage(records).items():
            set_storage(state, address, word(slot), U256(value))
        batches.append((cls, builder, first, last))
    replay = OfflineReplay(state, monkeypatch, cutoff=cutoff)
    output = replay.activate_coverage(())
    assert output.requests == [
        bytes([cls.type]) + bytes(first) * cls.max_per_block
        for cls, _, first, _ in batches
    ]
    for _, builder, first, last in batches:
        assert (
            state.get_storage(
                registry.REGISTRY_ADDRESS,
                occupied_slot(first.pq_data[:40], builder=builder),
            )
            == 1
        )
        assert (
            state.get_storage(
                registry.REGISTRY_ADDRESS,
                occupied_slot(last.pq_data[:40], builder=builder),
            )
            == 0
        )

    if cutoff == 3:
        output = replay.activate_coverage(())
        assert output.requests == [
            bytes([cls.type]) + bytes(last) for cls, _, _, last in batches
        ]

    block, output, _ = replay.prepare(())
    assert output.requests == []
    replay.import_block(block)
    for cls, builder, _, last in batches:
        address = Address(bytes(cls.system_contract_address))
        assert state.get_storage(address, word(cls.queue_head_slot)) == (
            cls.max_per_block if cutoff == 2 else 0
        )
        assert state.get_storage(address, word(cls.queue_tail_slot)) == (
            cls.max_per_block + 1 if cutoff == 2 else 0
        )
        assert state.get_storage(
            registry.REGISTRY_ADDRESS,
            occupied_slot(last.pq_data[:40], builder=builder),
        ) == (cutoff == 3)


def test_transition_with_previous_fork_chain(state: State) -> None:
    """Keep the native transition compatible with the inherited chain."""
    grant_system_before_bogota(state)
    parent_header = header(environment(state, 1), ZERO)
    parent_hash = keccak256(rlp.encode(parent_header))
    ctx = environment(state, 2)
    ctx.block_hashes = [parent_hash]
    ctx.base_fee_per_gas = calculate_base_fee_per_gas(
        ctx.block_gas_limit,
        parent_header.gas_limit,
        parent_header.gas_used,
        parent_header.base_fee_per_gas,
    )
    output = apply_body(ctx, (), ())
    block_header = replace(
        header(ctx, parent_hash),
        state_root=state.compute_state_root(extract_block_diff(ctx.state)),
        transactions_root=root(output.transactions_trie),
        receipt_root=root(output.receipts_trie),
        withdrawals_root=root(output.withdrawals_trie),
        requests_hash=Bytes32(compute_requests_hash(output.requests)),
        block_access_list_hash=hash_block_access_list(
            output.block_access_list
        ),
    )
    # Sync retains the predecessor's BlockChain object across the no-op fork.
    parent = Block(parent_header, (), (), ())
    chain = AmsterdamChain([parent], state, U64(1))  # type: ignore[list-item]
    block = Block(block_header, (), (), ())
    state_transition(chain, block)  # type: ignore[arg-type]
    assert chain.blocks[-1] == block


@pytest.mark.parametrize("size", [1, 149, 151, 150 * 1025])
def test_malformed_validator_batch(state: State, size: int) -> None:
    """Reject unframed or oversized validator dequeue output."""
    with pytest.raises(InvalidBlock, match="Malformed validator"):
        cover_validator_registrations(environment(state, 1), bytes(size))


def test_registry_coverage_cutoff_and_funding(
    state: State, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Replay real queue dequeues, cutoff, and post-cutoff funding."""
    vectors = json.loads(
        (FIXTURES / "credential_deposit_vectors.json").read_text()
    )["vectors"]
    direct, preregistration = vectors[0], vectors[-1]
    replay = OfflineReplay(state, monkeypatch, coverage=2, cutoff=3)
    signed = Transaction(gas_limit=21_000).with_signature_and_sender()
    assert signed.sender is not None
    registration = ValidatorPQRegistrationRequest.from_index(0)
    consolidation = ValidatorPQRegistrationRequest.consolidation_from_index(1)
    builder = BuilderPQRegistrationRequest.from_index(0)
    builder_only = BuilderPQRegistrationRequest.from_index(1)

    queued, pre_coverage, _ = replay.prepare(
        (
            transaction(
                0,
                VALIDATOR_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
                registration.calldata,
                registration.get_fee(),
            ),
            transaction(
                1,
                VALIDATOR_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
                consolidation.calldata,
                consolidation.get_fee(),
            ),
            transaction(
                2,
                BUILDER_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
                builder.calldata,
                builder.get_fee(),
            ),
            transaction(
                3,
                BUILDER_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
                builder_only.calldata,
                builder_only.get_fee(),
            ),
        ),
    )
    assert pre_coverage.requests == []
    replay.import_block(queued)
    assert (
        state.get_storage(
            registry.REGISTRY_ADDRESS, writer_slot(SYSTEM_ADDRESS)
        )
        == 1
    )
    historical = replay.activate_coverage(())
    assert historical.requests == [
        b"\x05"
        + bytes(registration.with_source_address(signed.sender))
        + bytes(consolidation.with_source_address(signed.sender)),
        b"\x06"
        + bytes(builder.with_source_address(signed.sender))
        + bytes(builder_only.with_source_address(signed.sender)),
    ]
    key = registration.pq_data[:40]
    assert key == builder.pq_data
    occupancy = occupied_slot(key)
    builder_occupancy = occupied_slot(key, builder=True)
    assert key != builder_only.pq_data
    assert occupancy != builder_occupancy
    builder_only_slot = occupied_slot(builder_only.pq_data, builder=True)
    validator_other_slot = occupied_slot(builder_only.pq_data)
    assert state.get_storage(registry.REGISTRY_ADDRESS, builder_only_slot) == 1
    assert (
        state.get_storage(registry.REGISTRY_ADDRESS, validator_other_slot) == 0
    )
    assert state.get_storage(registry.REGISTRY_ADDRESS, builder_occupancy) == 1
    assert state.get_account_optional(registry.DEPOSIT_ADDRESS) is None
    assert (
        state.get_storage(
            registry.REGISTRY_ADDRESS, writer_slot(SYSTEM_ADDRESS)
        )
        == 1
    )
    assert any(
        account.address == registry.REGISTRY_ADDRESS
        for account in historical.block_access_list
    )
    assert state.get_storage(registry.REGISTRY_ADDRESS, occupancy) == 1

    cutoff_tx = transaction(
        4,
        registry.DEPOSIT_ADDRESS,
        b"\x01" + registration.pq_data[:40] + (1).to_bytes(8, "little"),
        10**9,
    )
    legacy_deposit = DepositRequest.from_index(0)
    cutoff_block, cutoff, _ = replay.prepare(
        (
            cutoff_tx,
            transaction(
                5,
                VALIDATOR_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
                registration.calldata,
                registration.get_fee(),
            ),
            transaction(
                6,
                BUILDER_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
                builder.calldata,
                builder.get_fee(),
            ),
            transaction(
                7,
                DEPOSIT_CONTRACT_ADDRESS,
                legacy_deposit.calldata,
                legacy_deposit.value,
            ),
        ),
    )
    assert cutoff.requests == []
    assert parse_deposit_requests(cutoff) == bytes(legacy_deposit)
    first_receipt = trie_get(cutoff.receipts_trie, cutoff.receipt_keys[0])
    assert isinstance(first_receipt, Receipt) and not first_receipt.succeeded
    pre_root = state_root(state)
    wrong_parent = replace(cutoff_block.header, parent_hash=ZERO)
    with pytest.raises(InvalidBlock):
        replay.import_block(replace(cutoff_block, header=wrong_parent))
    assert state_root(state) == pre_root
    assert state.get_account_optional(registry.DEPOSIT_ADDRESS) is None
    queue_addresses = {
        VALIDATOR_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
        BUILDER_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
    }
    queue_bal = [
        account
        for account in cutoff.block_access_list
        if account.address in queue_addresses
    ]
    assert {account.address for account in queue_bal} == queue_addresses
    for account in queue_bal:
        expected_index = (
            2
            if account.address
            == VALIDATOR_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS
            else 3
        )
        assert {
            change.block_access_index
            for slot in account.storage_changes
            for change in slot.changes
        } == {expected_index}
    replay.import_block(cutoff_block)
    for queue in queue_addresses:
        assert state.get_storage(queue, word(2)) == 0
        assert state.get_storage(queue, word(3)) == 1
    assert state.get_storage(registry.DEPOSIT_ADDRESS, ZERO) == 0
    assert (
        state.get_storage(
            registry.REGISTRY_ADDRESS, writer_slot(SYSTEM_ADDRESS)
        )
        == 0
    )
    assert (
        state.get_storage(
            registry.REGISTRY_ADDRESS, writer_slot(registry.DEPOSIT_ADDRESS)
        )
        == 1
    )

    direct_record = bytes.fromhex(direct["settings"]) + direct[
        "amount_gwei"
    ].to_bytes(8, "little")
    pending_record = bytes.fromhex(preregistration["finalize"])[1:]
    top_up_record = key + (1).to_bytes(8, "little")
    txs = (
        transaction(
            8,
            registry.DEPOSIT_ADDRESS,
            b"\x01" + top_up_record,
            10**9,
        ),
        transaction(
            9,
            registry.DEPOSIT_ADDRESS,
            b"\x00" + direct_record + bytes.fromhex(direct["proof"]),
            direct["amount_gwei"] * 10**9,
        ),
        transaction(
            10,
            registry.DEPOSIT_ADDRESS,
            bytes.fromhex(preregistration["preregister"]),
        ),
        transaction(
            11,
            registry.DEPOSIT_ADDRESS,
            b"\x07" + pending_record,
            preregistration["amount_gwei"] * 10**9,
        ),
        transaction(
            12,
            registry.DEPOSIT_ADDRESS,
            b"\x01" + builder_only.pq_data + (1).to_bytes(8, "little"),
            10**9,
        ),
    )
    funding_block, funding, _ = replay.prepare(txs)
    denied = trie_get(funding.receipts_trie, funding.receipt_keys[-1])
    assert isinstance(denied, Receipt) and not denied.succeeded
    expected = [
        b"\x09" + direct_record + pending_record,
        b"\x0a" + top_up_record,
    ]
    assert funding.requests == expected
    assert (
        compute_requests_hash(funding.requests)
        == sha256(
            b"".join(sha256(batch).digest() for batch in expected)
        ).digest()
    )
    replay.import_block(funding_block)
    assert state.get_storage(registry.DEPOSIT_ADDRESS, word(1)) == 0
    assert state.get_storage(registry.DEPOSIT_ADDRESS, word(2)) == 0
    deposit_account = state.get_account_optional(registry.DEPOSIT_ADDRESS)
    assert deposit_account is not None
    assert (
        deposit_account.balance
        == (1 + direct["amount_gwei"] + preregistration["amount_gwei"]) * 10**9
    )


def test_signed_builder_funding(
    state: State, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Import builder funding after cutoff and reject the fifth record."""
    vectors = json.loads(
        (FIXTURES / "builder_deposit_vectors.json").read_text()
    )["vectors"]
    replay = OfflineReplay(state, monkeypatch)
    replay.activate_coverage(())

    def funding_tx(index: int, nonce: int) -> LegacyTransaction:
        vector = vectors[index]
        return transaction(
            nonce,
            registry.DEPOSIT_ADDRESS,
            bytes.fromhex(vector["calldata"]),
            vector["amount_gwei"] * 10**9,
        )

    cutoff, output, _ = replay.prepare((funding_tx(0, 0),))
    receipt = trie_get(output.receipts_trie, output.receipt_keys[0])
    assert isinstance(receipt, Receipt) and not receipt.succeeded
    assert output.requests == []
    deposit_changes = next(
        account
        for account in output.block_access_list
        if account.address == registry.DEPOSIT_ADDRESS
    )
    inhibitor_changes = next(
        slot.changes
        for slot in deposit_changes.storage_changes
        if slot.slot == 0
    )
    assert [
        (int(change.block_access_index), int(change.new_value))
        for change in inhibitor_changes
    ] == [(0, int(U256.MAX_VALUE)), (2, 0)]
    replay.import_block(cutoff)

    transactions = tuple(funding_tx(i, i + 1) for i in range(5))
    block, output, _ = replay.prepare(transactions)
    assert all(
        slot.slot != 0
        for account in output.block_access_list
        if account.address == registry.DEPOSIT_ADDRESS
        for slot in account.storage_changes
    )
    expected = bytes.fromhex("0b") + b"".join(
        bytes.fromhex(vector["log"])[1:] for vector in vectors[:4]
    )
    assert output.requests == [expected]
    assert compute_requests_hash(output.requests).hex() == (
        "14fb0eb91cf35426e54d30ab36fc5a3c63131fd0839518961d657d646e127c38"
    )
    for index, key in enumerate(output.receipt_keys):
        receipt = trie_get(output.receipts_trie, key)
        assert isinstance(receipt, Receipt)
        assert receipt.succeeded == (index < 4)
        logs = [
            log.data
            for log in receipt.logs
            if log.address == registry.DEPOSIT_ADDRESS and not log.topics
        ]
        assert logs == (
            [bytes.fromhex(vectors[index]["log"])] if index < 4 else []
        )
    before = state_root(state)
    for field in ("requests_hash", "receipt_root", "block_access_list_hash"):
        bad_header = replace(block.header, **{field: ZERO})
        with pytest.raises(InvalidBlock):
            replay.import_block(replace(block, header=bad_header))
        assert state_root(state) == before
    replay.import_block(block)
    assert state_root(state) == block.header.state_root
    for index, vector in enumerate(vectors):
        slot = keccak256(bytes.fromhex(vector["registry_key"]) + ZERO)
        assert state.get_storage(registry.REGISTRY_ADDRESS, slot) == (
            index < 4
        )
    assert state.get_storage(registry.DEPOSIT_ADDRESS, word(3)) == 0

    refill, refill_output, _ = replay.prepare((funding_tx(4, 6),))
    assert refill_output.requests == [
        b"\x0b" + bytes.fromhex(vectors[4]["log"])[1:]
    ]
    replay.import_block(refill)


def test_native_t8n_matches_dispatch(
    state: State, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Compare t8n with signed native imports and check allocation rollback."""
    vectors = json.loads(
        (FIXTURES / "builder_deposit_vectors.json").read_text()
    )["vectors"]
    vector = vectors[0]
    replay = OfflineReplay(state, monkeypatch)
    cache = ForkCache()

    def allocation() -> Alloc:
        return Alloc.model_validate(
            {
                bytes(address).hex(): {
                    "nonce": int(account.nonce),
                    "balance": int(account.balance),
                    "code": "0x"
                    + bytes(state.get_code(account.code_hash)).hex(),
                    "storage": {
                        int.from_bytes(slot): int(value)
                        for slot, value in storage._data.items()
                    }
                    if (storage := state._storage_tries.get(address))
                    else {},
                }
                for address, account in state._main_trie._data.items()
                if account is not None
            }
        )

    def fill(
        block: Any,
        txs: list[Transaction],
        fork: Any,
        parent_fork: Any,
        *,
        alloc: Alloc | None = None,
    ) -> Any:
        header = block.header
        return T8N(
            TransitionTool.TransitionToolData(
                alloc=allocation() if alloc is None else alloc,
                env=Environment(
                    number=int(header.number),
                    timestamp=int(header.timestamp),
                    slot_number=int(header.slot_number),
                    gas_limit=int(header.gas_limit),
                    base_fee_per_gas=int(header.base_fee_per_gas),
                    fee_recipient=header.coinbase,
                    parent_beacon_block_root=header.parent_beacon_block_root,
                    block_hashes={int(header.number) - 1: header.parent_hash},
                    excess_blob_gas=int(header.excess_blob_gas),
                    prev_randao=int.from_bytes(header.prev_randao),
                ),
                txs=txs,
                fork=fork,
                parent_fork=parent_fork,
                chain_id=1,
                reward=-1,
                blob_schedule=None,
            ),
            cache=cache,
        ).run()

    for number, fork, parent_fork in (
        (1, Bogota, Amsterdam),
        (2, Izar, Bogota),
        (3, Izar, Izar),
    ):
        txs = []
        if number > 1:
            txs = [
                Transaction(
                    nonce=number - 2,
                    to=registry.DEPOSIT_ADDRESS,
                    data=bytes.fromhex(vector["calldata"]),
                    value=vector["amount_gwei"] * 10**9,
                    gas_limit=3_000_000,
                ).with_signature_and_sender()
            ]
        signed = tuple(
            rlp.decode_to(LegacyTransaction, tx.rlp()) for tx in txs
        )
        block, native, _ = replay.prepare(signed)
        if number == 2:
            broken = allocation()
            verifier = FixtureAddress(registry.VERIFIER_ADDRESS)
            verifier_account = broken[verifier]
            assert verifier_account is not None
            broken[verifier] = verifier_account.model_copy(
                update={"code": Bytes()}
            )
            broken.migrate_state_commitment(fork.state_commitment())
            before = broken.state_root()
            rejected = fill(block, txs, fork, parent_fork, alloc=broken)
            assert rejected.result.block_exception is not None
            assert rejected.alloc.materialize().state_root() == before
            assert (
                FixtureAddress(registry.DEPOSIT_ADDRESS)
                not in rejected.alloc.materialize()
            )

            def reject_requests(*args: Any, **kwargs: Any) -> None:
                raise InvalidBlock

            with monkeypatch.context() as patch:
                patch.setattr(
                    izar_fork,
                    "process_general_purpose_requests",
                    reject_requests,
                )
                rejected = fill(block, txs, fork, parent_fork)
            assert rejected.result.block_exception is not None
            assert rejected.alloc.materialize().state_root() == state_root(
                state
            )
        result = fill(block, txs, fork, parent_fork).result
        assert result.block_exception is None
        assert result.state_root == block.header.state_root
        assert result.receipts_root == block.header.receipt_root
        assert (
            result.block_access_list_hash
            == block.header.block_access_list_hash
        )
        assert list(result.requests or []) == native.requests
        assert result.requests_hash == block.header.requests_hash
        assert (len(native.requests) == 1) == (number == 3)
        replay.import_block(block)


def test_eest_resolves_izar_parent_schedule() -> None:
    """Fill I* and I*+1 with the normal EEST parent fork selection."""
    vector = json.loads(
        (FIXTURES / "builder_deposit_vectors.json").read_text()
    )["vectors"][0]
    sender = Transaction(gas_limit=21_000).with_signature_and_sender().sender
    assert sender is not None
    pre = Alloc.model_validate(
        {
            **Bogota.pre_allocation_blockchain(),
            sender: {"balance": 10**24},
        }
    )
    filler = BlockchainTest(
        pre=pre,
        post=Alloc(),
        fork=BogotaToIzarAtTime15k,
        chain_id=1,
        blocks=[],
    )
    tool = ExecutionSpecsTransitionTool()
    env = Environment(
        parent_timestamp=14_999,
        parent_gas_limit=60_000_000,
        parent_gas_used=0,
        parent_base_fee_per_gas=1,
        parent_blob_gas_used=0,
        parent_excess_blob_gas=0,
        slot_number=0,
        block_hashes={0: ZERO},
    )
    try:
        for index in range(2):
            tx = Transaction(
                nonce=index,
                to=registry.DEPOSIT_ADDRESS,
                data=bytes.fromhex(vector["calldata"]),
                value=vector["amount_gwei"] * 10**9,
                gas_limit=3_000_000,
            )
            built = filler.generate_block_data(
                tool,
                FillerBlock(
                    timestamp=15_000 + index,
                    slot_number=index + 1,
                    txs=[tx],
                ),
                env,
                pre,
            )
            assert not built.result.block_exception
            assert built.requests == (
                [Bytes(b"\x0b" + bytes.fromhex(vector["log"])[1:])]
                if index
                else []
            )
            env = apply_new_parent(built.env, built.header)
            pre = (
                built.alloc
                if isinstance(built.alloc, Alloc)
                else built.alloc.materialize()
            )
    finally:
        tool.shutdown()


@pytest.mark.parametrize(
    ("tag", "width", "count", "error"),
    [
        (0, 128, 32, None),
        (1, 48, 32, None),
        (0, 128, 33, "funding cap"),
        (1, 48, 33, "funding cap"),
        (2, 48, 1, "Malformed"),
        (0, 127, 1, "Malformed"),
        (1, 49, 1, "Malformed"),
    ],
)
def test_credential_receipt_framing(
    tag: int, width: int, count: int, error: str | None
) -> None:
    """Check receipt extraction boundaries with synthetic parser inputs."""
    output = izar_vm.BlockOutput()
    records = [bytes([index]) * width for index in range(count)]
    for index, record in enumerate(records):
        key = rlp.encode(Uint(index))
        output.receipt_keys += (key,)
        logs = (
            Log(registry.DEPOSIT_ADDRESS, (ZERO,), b"ignored topic"),
            Log(registry.DEPOSIT_ADDRESS, (), bytes([tag]) + record),
        )
        receipt = Receipt(True, Uint(0), Bytes256(bytes(256)), logs)
        trie_set(output.receipts_trie, key, receipt)

    if error is None:
        assert extract_funding_requests(output) == [
            bytes([9 + tag]) + b"".join(records)
        ]
    else:
        with pytest.raises(InvalidBlock, match=error):
            extract_funding_requests(output)


def test_builder_receipt_source_and_independent_cap() -> None:
    """Restrict the candidate batch to precisely framed deposit logs."""
    emitter = registry.DEPOSIT_ADDRESS
    payload = b"\x02" + bytes(68)
    builder = Log(emitter, (), payload)
    ignored = (
        Log(Address(bytes(20)), (), payload),
        Log(emitter, (ZERO,), payload),
    )
    validator_logs = (Log(emitter, (), bytes(129)),) * 32 + (
        Log(emitter, (), b"\x01" + bytes(48)),
    ) * 32

    def output_for(logs: tuple[Log, ...]) -> izar_vm.BlockOutput:
        output = izar_vm.BlockOutput()
        key = rlp.encode(Uint(0))
        output.receipt_keys = (key,)
        receipt = Receipt(True, Uint(0), Bytes256(bytes(256)), logs)
        trie_set(output.receipts_trie, key, receipt)
        return output

    accepted = extract_funding_requests(output_for(validator_logs))
    mixed = output_for(ignored + validator_logs + (builder,) * 4)
    assert extract_funding_requests(mixed) == (
        accepted + [b"\x0b" + bytes(68 * 4)]
    )
    for malformed in (payload[:-1], payload + b"\x00"):
        with pytest.raises(InvalidBlock, match="Malformed"):
            extract_funding_requests(
                output_for((Log(emitter, (), malformed),)),
            )
    with pytest.raises(InvalidBlock, match="Builder funding cap exceeded"):
        extract_funding_requests(output_for((builder,) * 5))


@pytest.mark.parametrize("prior", [0, 1, 2])
def test_registry_coverage_word(state: State, prior: int) -> None:
    """Validate checked writes and skipped consolidation records."""
    key = b"\x10" * 20 + b"\x20" * 20
    slot = occupied_slot(key)
    set_storage(state, registry.REGISTRY_ADDRESS, slot, U256(prior))
    record = bytes(68) + key + bytes(42)
    ctx = environment(state, 1)
    # Even SYSTEM needs a grant for value writes.
    if prior < 2:
        with pytest.raises(InvalidBlock, match="call failed"):
            cover_validator_registrations(ctx, record)
    set_storage(
        state, registry.REGISTRY_ADDRESS, writer_slot(SYSTEM_ADDRESS), U256(1)
    )
    ctx = environment(state, 1)
    consolidation = bytes(100) + b"\xaa" * 48 + bytes(2)
    cover_validator_registrations(ctx, consolidation)
    assert not ctx.state.storage_writes
    if prior == 2:
        with pytest.raises(InvalidBlock, match="prior registry occupancy"):
            cover_validator_registrations(ctx, record)
        assert state.get_storage(registry.REGISTRY_ADDRESS, slot) == prior
    else:
        cover_validator_registrations(ctx, record + record)
        apply_changes_to_state(state, extract_block_diff(ctx.state))
        assert state.get_storage(registry.REGISTRY_ADDRESS, slot) == 1
