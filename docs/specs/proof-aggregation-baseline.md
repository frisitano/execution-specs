# Experimental EIP-8288 aggregation baseline

This branch ports the aggregation changes from execution-specs PR4052
(`ef8729367`, `724c4e450`, `0e66b1a69`) onto Bogota
`ff8319abe6efbc25d9af8dd9c7067d2323bfbd7e`. The original complete PR
history remains on `baseline/eip8288`. This port is experimental and is
not an upstream-accepted composition.

Current Bogota's `PROOF=3`, claim-only `HASCLAIM`, zero proof flags,
protocol-verifier addresses, nonce-key field and verifier costs are retained.
A stripped leanSPHINCS proof retains its claim and declared signature length;
its budget must cover warm entry plus the protocol verifier's fixed cost.
Protocol-verifier execution does not read account state into the block access
list. Stripping therefore adds no such read. Code can inspect a verified
claim, the original data length and the full charged execution budget.

EIP-8288 introduces a stable transaction identifier computed by stripping
aggregatable proofs before hashing the transaction encoding. The native
transaction hash API and fixture framework both return this identifier.
The previous proof-witness hash helper is removed; it cannot be reconstructed
from a stripped transaction. Signatures still bind canonical claims and proof
lengths. Inline and stripped encodings have distinct bytes but the same ID.

The dependency proof is a real recursive leanVM aggregate of leanSPHINCS
claims using the pinned `py-lean-pq` binding. Header commitments, exact claim
coverage, deduplication and sorting are checked by native block processing.
This does not provide a LeanDA guest, verification key or recursive LeanDA
adapter. It does not include EIP-7805.

Native fixtures can be generated with `fill
 tests/bogota/eip8288_proof_aggregation --fork Bogota --output <directory>
 --skip-index -n 0`. Fixture generation and native fixture consumption are
separate checks; neither establishes external-client interoperability.
