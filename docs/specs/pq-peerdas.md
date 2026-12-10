# Experimental post-quantum PeerDAS delta

This branch adds native EIP-8479 commitment handling on top of the complete
EIP-8288 aggregation port at `a021bab2a`, based on Bogota
`ff8319abe6efbc25d9af8dd9c7067d2323bfbd7e`. The separate `baseline/eip8288`
branch retains that exact history. The reconciliation is documented in `proof-aggregation-baseline.md`. This feature does not include EIP-7805.

## Implemented native rules

The actual frame transaction's final RLP field is `blob_commitments`, an ordered
list of full 32-byte Merkle roots. Both canonical signing and transaction
identity bind the complete roots, including their first bytes and ordering.
The internal `blob_versioned_hashes` property is a derived EVM view only:
`0x02 || root[1:]`. It feeds the existing BLOBHASH and blob-gas paths without
changing the wire commitment. Repeated references are retained and charged;
there are at most six references per transaction. Legacy type-three KZG
transactions are rejected by post-fork native validation.

Authenticated consensus-bid roots are checked at the Engine/payload boundary
with `validate_payload_blob_commitments`, independently of collection order.
They are not fields of the native execution environment or block fixtures.
Native execution retains transaction roots, LeanDA claim coverage, fee accounting
and aggregate-proof validation. The adapter checks membership before calling
`state_transition(chain, block, dependency_proof)`; no public Engine version
is assigned by this delta.

The testing framework's transaction model, native JSON loader, signing fields
and EIP mixin construct this format directly; there is no parallel transaction
projection or manually extracted Markdown interpreter.

## Assumed LeanDA guest API

The operator selected an updated leanVM guest and its API as an external
assumption. This branch specifies the required binding as `py_lean_pq.leanda`;
it does not implement or claim to have tested that guest.

The fixed backend profile supplies a nonzero 32-byte guest-key hash and a
positive verification cost. All implementations of this experimental fork
must pin the same guest/profile revision. The cost is a consensus parameter,
not a measured value selected independently by each client. The repository
ships no guessed guest key or production gas number.

The binding must implement:

- `verify_batch(public_input_hash, key_hash, witness) -> bool`: prove that
  the pinned guest returns True for the exact EIP-8479 public-input digest.
- `verify_aggregate(claims, witness) -> bool`: recursively verify exactly the
  sorted, deduplicated `(scheme, data_hash, verification_key_hash)` claims,
  including the LeanDA batch-to-root coverage relation. Scheme `0x12` names
  LeanDA and `0x10` names the inherited leanSPHINCS claims.

Batch inputs use an eight-byte little-endian root count, ordered full roots,
proposal domains `0x14000000`, `0x15000000`, `0x16000000`, and both derived
128-bit challenges. A batch statement and a per-root claim are different
objects. The guest/aggregate must establish their relationship; a host list
of roots is not proof of coverage.

### Mapping onto current proof frames

The proposal's old mode-five dependency syntax is mapped explicitly onto
current Bogota `PROOF=3`: a stripped claim carries `guest_key || full_root`
and a declared inline-proof length of zero. There is no inline per-root
STARK; the received block aggregate proves those claims. The verifier address
`0x81a4` is an experimental fork-local assignment, not an upstream allocation.
Flags and state-gas budget must be zero; execution budget covers warm entry
plus the fixed profile's verification cost. A zero root is literal, never a
request to substitute the transaction signature hash.

Every transaction root must have a matching claim. All LeanDA claims, including
additional claims, must refer to the authenticated bid's full roots. Repeated
transaction references remain signed and charged individually; the block
claim set is deduplicated. Header dependency digests hash canonical 96-byte
scheme/data/key entries. Full execution and block aggregate verification are
both required before state changes are accepted.

Missing backend code raises unavailable. Invalid statements/proofs reject.
The test-only allow-list backends under `tests/` establish API and native
execution wiring only; their fixture bytes are not STARK proofs. Genuine
signature aggregate validation remains available independently. Guest proving
and recursive LeanDA soundness remain external assumptions under this scope.

## Validation and client boundary

Use the repository's normal test and fixture tools. Native codec/signing,
root membership, repeated-reference gas, bounds and fail-closed tests are in
`tests/json_loader/test_pq_blob_commitments.py`; upstream aggregation tests
remain under `tests/bogota/eip8288_proof_aggregation/`.

Reth's dependency-frame branch and this proof-frame branch are different
experimental schemas. Client compatibility requires pinned matching revisions,
Engine/transport reconciliation and shared fixtures before live integration.
