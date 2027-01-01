"""
Constants of the System Registry backfill.

The backfill records the public keys that validators and builders
registered before the post-quantum upgrade. The keys are a fixed list,
[`BACKFILL_ENTRIES`][e], of which each block records the next
[`BACKFILL_ENTRIES_PER_BLOCK`][pb] until the list is exhausted.

[e]: ref:ethereum.forks.bogota.registry_backfill.BACKFILL_ENTRIES
[pb]: ref:ethereum.forks.bogota.registry_backfill.BACKFILL_ENTRIES_PER_BLOCK
"""

from typing import Tuple

from ethereum_types.bytes import Bytes, Bytes32
from ethereum_types.numeric import Uint

from ethereum.crypto.hash import keccak256

from .utils.hexadecimal import hex_to_address

SYSTEM_REGISTRY_ADDRESS = hex_to_address(
    "0x0000000000000000000000000000000000008395"
)
BACKFILL_CONTRACT_ADDRESS = hex_to_address(
    "0x0000000000000000000000000000000000008591"
)
BACKFILL_COUNT_SLOT = Bytes32(bytes(32))
BACKFILL_ENTRIES_PER_BLOCK = Uint(1024)
SET_AUTHORITY_SELECTOR = keccak256(b"setAuthority(address,bool)")[:4]

BACKFILL_ENTRIES: Tuple[Bytes, ...] = ()
"""
Role byte followed by the public key, for each key to record. The list of a
network is fixed once the post-quantum upgrade is finalized.
"""
