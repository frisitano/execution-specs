"""Check the proposed Merkle-batch guest and subset verification relation."""

import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import py_lean_pq
import pytest
from ethereum_types.bytes import Bytes, Bytes32

from ethereum.crypto import lean_da
from ethereum.crypto import lean_da_guest as guest
from ethereum.crypto.hash import keccak256

KEY = Bytes32(b"\x42" * 32)
WITNESS = b"TEST ONLY batch verifier fixture; not a STARK"


def independent_batch_root(roots):
    """Build the expected padded tree recursively with literal domains."""
    width = 1 << (len(roots) - 1).bit_length()
    leaves = [keccak256(b"\x19\0\0\0" + root) for root in roots]
    leaves += [keccak256(b"\x1b\0\0\0")] * (width - len(roots))

    def tree(nodes):
        if len(nodes) == 1:
            return nodes[0]
        middle = len(nodes) // 2
        return keccak256(
            b"\x1a\0\0\0" + tree(nodes[:middle]) + tree(nodes[middle:])
        )

    return keccak256(
        b"\x14\0\0\0" + len(roots).to_bytes(8, "little") + tree(leaves)
    )


@pytest.mark.parametrize("count", [1, 2, 3, 5, 8])
def test_batch_tree_and_selective_openings(count):
    """Bind order, count and every selected leaf with independent hashing."""
    roots = [Bytes32(i.to_bytes(32, "little")) for i in range(count)]
    commitment = guest.compute_batch_commitment(roots)
    assert commitment == independent_batch_root(roots)
    for index in range(count):
        opening = guest.compute_batch_opening(roots, index)
        assert len(opening.siblings) == (count - 1).bit_length()
        assert guest.verify_batch_opening(commitment, count, opening)
        assert not guest.verify_batch_opening(commitment, count + 1, opening)
        assert not guest.verify_batch_opening(
            commitment, count, replace(opening, index=count)
        )
        assert not guest.verify_batch_opening(
            commitment,
            count,
            replace(opening, blob_commitment=Bytes32(b"\xff" * 32)),
        )
        assert not guest.verify_batch_opening(
            commitment,
            count,
            replace(opening, siblings=(*opening.siblings, roots[0])),
        )
        if count > 1:
            assert not guest.verify_batch_opening(
                commitment, count, replace(opening, index=(index + 1) % count)
            )
            changed = (Bytes32(b"\xff" * 32), *opening.siblings[1:])
            assert not guest.verify_batch_opening(
                commitment, count, replace(opening, siblings=changed)
            )
    if count > 1:
        assert commitment != guest.compute_batch_commitment(
            list(reversed(roots))
        )
    assert commitment != guest.compute_batch_commitment([*roots, roots[-1]])


def test_batch_rejects_empty_malformed_and_padding_indices():
    """Reject malformed dimensions before accepting any opening."""
    root = Bytes32(bytes(32))
    with pytest.raises(ValueError):
        guest.compute_batch_commitment([])
    with pytest.raises(ValueError):
        guest.compute_batch_commitment([b"short"])
    with pytest.raises(ValueError):
        guest.compute_batch_opening([root], 1)
    opening = guest.compute_batch_opening([root], 0)
    commitment = guest.compute_batch_commitment([root])
    for count in [0, -1, 2**64]:
        assert not guest.verify_batch_opening(commitment, count, opening)
    assert not guest.verify_batch_opening(
        commitment, 1, replace(opening, blob_commitment=b"short")
    )
    assert keccak256(guest.BATCH_LEAF_DOMAIN + root) != keccak256(
        guest.BATCH_PADDING_DOMAIN
    )
    assert keccak256(guest.BATCH_LEAF_DOMAIN + root) != keccak256(
        guest.CELL_LEAF_DOMAIN + root
    )


def test_subset_verifies_original_batch_once(monkeypatch):
    """Preserve the original statement when selecting or reordering roots."""
    roots = [Bytes32(bytes([i]) * 32) for i in range(5)]
    commitment = guest.compute_batch_commitment(roots)
    statement = guest.public_input_hash(guest.derive_public_input(commitment))
    calls = []

    class Backend:
        batch_commitment_scheme = lean_da.BATCH_COMMITMENT_SCHEME
        verification_key_hash = KEY
        verification_gas = 1

        def verify_batch(self, data_hash, key_hash, witness):
            calls.append((data_hash, key_hash, witness))
            return (data_hash, key_hash, witness) == (statement, KEY, WITNESS)

    monkeypatch.setattr(py_lean_pq, "leanda", Backend(), raising=False)
    selected = [guest.compute_batch_opening(roots, i) for i in [4, 1]]
    assert lean_da.verify_batch_subset(commitment, 5, selected, KEY, WITNESS)
    assert calls == [(statement, KEY, WITNESS)]
    assert lean_da.batch_public_input_hash([roots[4], roots[1]]) != statement
    calls.clear()
    assert not lean_da.verify_batch_subset(
        commitment, 5, [selected[0], selected[0]], KEY, WITNESS
    )
    assert not lean_da.verify_batch_subset(
        commitment, 5, [replace(selected[0], index=1)], KEY, WITNESS
    )
    assert calls == []
    assert not lean_da.verify_batch_subset(
        commitment,
        5,
        iter([replace(selected[0], blob_commitment=Bytes32(bytes(32)))]),
        KEY,
        WITNESS,
    )
    assert calls == []
    assert not lean_da.verify_batch_subset(
        commitment, 5, selected, KEY, WITNESS + b"x"
    )
    assert not lean_da.verify_batch_subset(
        commitment, 5, selected, Bytes32(bytes(32)), WITNESS
    )
    assert not lean_da.verify_batch_subset(commitment, 5, [], KEY, WITNESS)


def test_old_backend_profile_is_unavailable(monkeypatch):
    """Require the new batch statement profile rather than an old binding."""

    class OldBackend:
        verification_key_hash = KEY
        verification_gas = 1

    monkeypatch.setattr(py_lean_pq, "leanda", OldBackend(), raising=False)
    with pytest.raises(lean_da.LeanDAUnavailable):
        lean_da.backend()


def test_guest_recomputes_binding_and_checks_each_challenge(monkeypatch):
    """Execute both checks for every blob without combining their residuals."""
    blob = Bytes(bytes(guest.EXTENDED_BLOB_BYTES))
    roots = [guest.compute_blob_commitment(blob)] * 2
    assert roots[0] == bytes.fromhex(
        "126948cc9e397ce920cad988d67d467dd247a86c0b2d1a30276e0b00afeaeeda"
    )
    public = guest.derive_public_input(guest.compute_batch_commitment(roots))
    private = guest.PrivateInput([blob, blob])
    assert guest.run_guest(public, private)
    with pytest.raises(ValueError):
        guest.run_guest(public, guest.PrivateInput([blob]))
    with pytest.raises(ValueError):
        guest.run_guest(public, guest.PrivateInput([Bytes(b"short")]))
    with pytest.raises(ValueError):
        guest.run_guest(
            replace(public, reed_solomon_challenges=(Bytes(bytes(15)),) * 2),
            private,
        )
    calls = []

    def check(data, challenge):
        calls.append(challenge)
        return True

    monkeypatch.setattr(guest, "verify_reed_solomon_relation", check)
    assert guest.run_guest(public, private)
    assert calls == list(public.reed_solomon_challenges) * 2

    def fail_second(data, challenge):
        return challenge != public.reed_solomon_challenges[1]

    monkeypatch.setattr(guest, "verify_reed_solomon_relation", fail_second)
    with pytest.raises(ValueError):
        guest.run_guest(public, private)


@pytest.mark.parametrize("as_iterator", [False, True])
def test_guest_rejects_invalid_codeword_with_matching_commitment(as_iterator):
    """Reject a noncodeword with a matching batch commitment and input."""
    data = Bytes(b"\x01" + bytes(guest.EXTENDED_BLOB_BYTES - 1))
    root = guest.compute_blob_commitment(data)
    public = guest.derive_public_input(guest.compute_batch_commitment([root]))
    with pytest.raises(ValueError):
        blobs = iter([data]) if as_iterator else [data]
        guest.run_guest(public, guest.PrivateInput(blobs))


def test_extension_field_and_nonzero_linear_codeword():
    """Check the field modulus and a known low-degree evaluation codeword."""
    # Y**2 = 1 + t*Y; the high limb is the coefficient of Y.
    assert guest._symbol_multiply(1 << 64, 1 << 64) == 1 | (2 << 64)
    assert guest._field_multiply(1 << 63, 2) == 0x1B
    # Evaluate (1 + 2Y)*X over K(i), independently of the guest evaluator.
    blob = Bytes(
        b"".join(
            (i | ((i << 1) << 64)).to_bytes(16, "little")
            for i in range(guest.EXTENDED_BLOB_BYTES // 16)
        )
    )
    root = guest.compute_blob_commitment(blob)
    public = guest.derive_public_input(guest.compute_batch_commitment([root]))
    assert guest.run_guest(public, guest.PrivateInput([blob]))


def test_optimized_python_still_rejects_invalid_guest_witness():
    """Keep rejection checks executable when Python assertions are disabled."""
    code = """
from ethereum.crypto import lean_da_guest as guest
from ethereum_types.bytes import Bytes
blob = Bytes(b"\\x01" + bytes(guest.EXTENDED_BLOB_BYTES - 1))
root = guest.compute_blob_commitment(blob)
public = guest.derive_public_input(guest.compute_batch_commitment([root]))
try:
    guest.run_guest(public, guest.PrivateInput([blob]))
except ValueError:
    raise SystemExit(0)
raise SystemExit(1)
"""
    result = subprocess.run(
        [sys.executable, "-O", "-c", code],
        env={
            **os.environ,
            "PYTHONPATH": str(Path(__file__).parents[2] / "src"),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_verifier_binds_seed_while_guest_consumes_public_challenges(
    monkeypatch,
):
    """Reject prover-selected challenges at the verifier boundary."""
    blob = Bytes(bytes(guest.EXTENDED_BLOB_BYTES))
    roots = [guest.compute_blob_commitment(blob)]
    commitment = guest.compute_batch_commitment(roots)
    canonical = guest.derive_public_input(commitment)
    supplied = replace(
        canonical, reed_solomon_challenges=(Bytes(bytes(16)),) * 2
    )
    canonical_hash = guest.public_input_hash(canonical)
    supplied_hash = guest.public_input_hash(supplied)
    assert canonical_hash != supplied_hash

    class Backend:
        batch_commitment_scheme = lean_da.BATCH_COMMITMENT_SCHEME
        verification_key_hash = KEY
        verification_gas = 1

        def verify_batch(self, data_hash, key_hash, witness):
            statements = {
                b"canonical": canonical_hash,
                b"supplied": supplied_hash,
            }
            return key_hash == KEY and statements.get(witness) == data_hash

    monkeypatch.setattr(py_lean_pq, "leanda", Backend(), raising=False)
    assert lean_da.verify_batch(roots, KEY, b"canonical")
    assert not lean_da.verify_batch(roots, KEY, b"supplied")
    opening = guest.compute_batch_opening(roots, 0)
    assert not lean_da.verify_batch_subset(
        commitment, 1, [opening], KEY, b"supplied"
    )

    def must_not_derive(_):
        raise RuntimeError("seed derivation belongs to the verifier")

    monkeypatch.setattr(guest, "derive_public_input", must_not_derive)
    # Zero codewords satisfy the relation for any supplied challenge. Their
    # proof is usable only when the verifier's expected public input matches.
    assert guest.run_guest(supplied, guest.PrivateInput([blob]))
