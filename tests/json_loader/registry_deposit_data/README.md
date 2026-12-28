# Offline registry and deposit fixtures

These fixtures exercise the Bogota and Izar execution transitions on an
offline chain. Exact registry and deposit runtimes are pinned by the
fork's code hashes. The EEST Bogota blockchain allocation includes the
registry and SYSTEM authority slot before the first Bogota block.

Bogota records occupancy for validator and builder registration keys
as the EIP-8483 queues are dequeued, preserves their request bytes, and
requires the new deposit address to remain absent. Validator
consolidations are excluded from occupancy tracking.

On the first Izar block, the fork installs the pinned deposit runtime
with inhibited constructor-equivalent storage. Funding is enabled at
block end after the checked writer handoff. Signed funding first
succeeds in the next block. Izar omits the original deposit and PQ
registration request batches. Existing builder deposit and exit queues
remain separate.

The offline fixtures use chain ID 1. Receipt-derived request types
0x09, 0x0a, and 0x0b are provisional. The first two carry validator
deposits and top-ups, and the third carries fresh builder deposits.
The funding caps are 32, 32, and 4, respectively.

Run the focused tests with:

```sh
pytest -q tests/json_loader/test_registry_deposit_fixture.py
```
