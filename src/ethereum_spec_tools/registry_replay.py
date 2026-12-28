"""Prepare and verify private Bogota/Izar blocks for paired replay."""

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ethereum_rlp import rlp
from ethereum_types.bytes import Bytes8, Bytes32
from ethereum_types.numeric import U64, U256, Uint

from ethereum.crypto.hash import keccak256
from ethereum.fork_criteria import ByBlockNumber
from ethereum.merkle_patricia_trie import root, trie_get
from ethereum.state import Address
from ethereum.state_mpt import state_root

from .forks import Hardfork
from .loaders.fixture_loader import Load
from .sync import ForkTracking


@dataclass(frozen=True)
class BlockContext:
    """Supply the beacon context independently of the EL block number."""

    timestamp: U256
    slot: U64
    parent_beacon_block_root: Bytes32
    prev_randao: Bytes32
    fee_recipient: Address
    gas_limit: Uint
    extra_data: bytes = b""


def prepare_block(
    chain: Any,
    dispatch: ForkTracking,
    context: BlockContext,
    signed_transactions: tuple[bytes, ...],
) -> tuple[Any, Any, Any]:
    """
    Execute a block body and assemble the header for normal import.

    Leave the parent state intact. Import separately through the selected
    fork to verify the derived commitments.
    """
    parent = chain.blocks[-1].header
    number = parent.number + Uint(1)
    selected = ForkTracking(dispatch.forks, number, context.timestamp)
    fork = selected.module("fork")
    env = fork.vm.BlockEnvironment(
        chain_id=chain.chain_id,
        state=fork.BlockState(chain.state),
        block_gas_limit=context.gas_limit,
        block_hashes=fork.get_last_256_block_hashes(chain),
        coinbase=context.fee_recipient,
        number=number,
        base_fee_per_gas=fork.calculate_base_fee_per_gas(
            context.gas_limit,
            parent.gas_limit,
            parent.gas_used,
            parent.base_fee_per_gas,
        ),
        time=context.timestamp,
        prev_randao=context.prev_randao,
        excess_blob_gas=fork.calculate_excess_blob_gas(parent),
        parent_beacon_block_root=context.parent_beacon_block_root,
        block_access_list_builder=fork.BlockAccessListBuilder(),
        slot_number=context.slot,
    )
    transactions = []
    for raw in signed_transactions:
        encoded = fork.encode_transaction(fork.decode_transaction(raw))
        if isinstance(encoded, bytes):
            canonical = encoded
        else:
            canonical = rlp.encode(encoded)
        if canonical != raw:
            raise ValueError("Noncanonical signed transaction")
        transactions.append(encoded)
    txs = tuple(transactions)
    if selected.active_fork.short_name == "izar":
        output = fork.apply_body(env, txs, (), parent)
    else:
        output = fork.apply_body(env, txs, ())
    diff = fork.extract_block_diff(env.state)
    header = fork.Header(
        parent_hash=env.block_hashes[-1],
        ommers_hash=fork.EMPTY_OMMER_HASH,
        coinbase=context.fee_recipient,
        state_root=chain.state.compute_state_root(diff),
        transactions_root=root(output.transactions_trie),
        receipt_root=root(output.receipts_trie),
        bloom=fork.logs_bloom(output.block_logs),
        difficulty=Uint(0),
        number=number,
        gas_limit=context.gas_limit,
        gas_used=Uint(max(output.block_gas_used, output.block_state_gas_used)),
        timestamp=context.timestamp,
        extra_data=context.extra_data,
        prev_randao=context.prev_randao,
        nonce=Bytes8(bytes(8)),
        base_fee_per_gas=env.base_fee_per_gas,
        withdrawals_root=root(output.withdrawals_trie),
        blob_gas_used=output.blob_gas_used,
        excess_blob_gas=env.excess_blob_gas,
        parent_beacon_block_root=context.parent_beacon_block_root,
        requests_hash=Bytes32(fork.compute_requests_hash(output.requests)),
        block_access_list_hash=fork.hash_block_access_list(
            output.block_access_list
        ),
        slot_number=context.slot,
    )
    return fork.Block(header, txs, (), ()), output, diff


def import_block(chain: Any, dispatch: ForkTracking, block: Any) -> Any:
    """Verify a prepared block through the ordinary fork tracker."""
    try:
        if dispatch.advance_block(block.header.timestamp):
            chain = dispatch.module("fork").apply_fork(chain)
        dispatch.module("fork").state_transition(chain, block)
    finally:
        head = chain.blocks[-1].header
        dispatch.set_block(head.number, head.timestamp)
    return chain


class ScheduledFork(Hardfork):
    """Give this private replay its own selector without patching modules."""

    def __init__(self, name: str, height: Uint) -> None:
        super().__init__(Hardfork.by_short_name(name).mod)
        self.activation = ByBlockNumber(height)

    @property
    def criteria(self) -> ByBlockNumber:
        """Return the configured fork activation."""
        return self.activation


def from_hex(value: str) -> bytes:
    """Decode hex from the offline input."""
    return bytes.fromhex(value.removeprefix("0x"))


def quantity(value: int | str) -> int:
    """Read an integer or an Ethereum hex quantity."""
    if isinstance(value, str):
        return int(value, 0)
    return value


def witness(genesis: bytes, block: Any, output: Any) -> dict[str, Any]:
    """Encode the verified block in the reference witness shape."""
    encoded_receipts = [
        trie_get(output.receipts_trie, key) for key in output.receipt_keys
    ]
    assert all(receipt is not None for receipt in encoded_receipts)
    header = block.header

    def hex_bytes(value: bytes) -> str:
        return "0x" + value.hex()

    return {
        "Block": hex_bytes(rlp.encode(block)),
        "Genesis": hex_bytes(genesis),
        "Receipts": hex_bytes(rlp.encode(encoded_receipts)),
        "AccessList": hex_bytes(rlp.encode(output.block_access_list)),
        "Requests": [hex_bytes(batch) for batch in output.requests],
        "Parent": hex_bytes(keccak256(rlp.encode(header))),
        "StateRoot": hex_bytes(header.state_root),
        "ReceiptsRoot": hex_bytes(header.receipt_root),
        "RequestsHash": hex_bytes(header.requests_hash),
        "BALHash": hex_bytes(header.block_access_list_hash),
    }


def replay(data: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Prepare and import supplied offline bodies without signing transactions.

    Select the private schedule and use the native fork transition.
    """
    coverage = Uint(quantity(data["coverage_start"]))
    cutoff = Uint(quantity(data["cutoff"]))
    if not Uint(0) < coverage < cutoff:
        raise ValueError("Invalid native fork schedule")
    legacy_fields = {
        "migration",
        "activation_parent_hash",
        "deposit_runtime",
        "builder_funding",
    }
    if legacy_fields.intersection(data):
        raise ValueError("Use the original replay revision for fixture inputs")
    forks: list[Hardfork] = [
        ScheduledFork("amsterdam", Uint(0)),
        ScheduledFork("bogota", coverage),
        ScheduledFork("izar", cutoff),
    ]
    genesis_raw = from_hex(data["genesis"])
    genesis = rlp.decode_to(forks[0].module("blocks").Block, genesis_raw)
    state = Load(forks[0]).json_to_state(data["allocation"])
    if (
        genesis.header.number != 0
        or genesis.transactions
        or genesis.ommers
        or genesis.withdrawals
        or genesis.header.state_root != state_root(state)
        or rlp.encode(genesis) != genesis_raw
    ):
        raise ValueError("Genesis block does not bind the supplied allocation")
    chain = (
        forks[1]
        .module("fork")
        .BlockChain([genesis], state, U64(quantity(data["chain_id"])))
    )
    dispatch = ForkTracking(forks, Uint(0), genesis.header.timestamp)
    rows = []
    for entry in data["blocks"]:
        context = BlockContext(
            timestamp=U256(quantity(entry["timestamp"])),
            slot=U64(quantity(entry["slot"])),
            parent_beacon_block_root=Bytes32(
                from_hex(entry["parent_beacon_block_root"])
            ),
            prev_randao=Bytes32(from_hex(entry["prev_randao"])),
            fee_recipient=Address(from_hex(entry["fee_recipient"])),
            gas_limit=Uint(quantity(entry["gas_limit"])),
            extra_data=from_hex(entry.get("extra_data", "")),
        )
        block, output, _ = prepare_block(
            chain,
            dispatch,
            context,
            tuple(from_hex(tx) for tx in entry["transactions"]),
        )
        chain = import_block(chain, dispatch, block)
        rows.append(witness(genesis_raw, block, output))
    return rows


def main() -> None:
    """Read a private replay input and write its witness array."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = replay(json.loads(args.input.read_text()))
    with args.output.open("x") as output:
        json.dump(result, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
