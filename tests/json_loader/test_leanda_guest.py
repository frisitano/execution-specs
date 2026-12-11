"""Check the original EIP flat-batch statement and executable guest."""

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


@pytest.mark.parametrize("count", [0, 1, 2, 3, 5, 8, 64])
def test_flat_batch_matches_original_eip(count):
    """Match the original count, root order and three domain encodings."""
    roots = [Bytes32(i.to_bytes(32, "little")) for i in range(count)]
    encoded = count.to_bytes(8, "little") + b"".join(roots)
    commitment = keccak256(b"\x14\0\0\0" + encoded)
    seed = keccak256(b"\x15\0\0\0" + encoded)
    expected = commitment + seed
    assert guest.encode_blob_commitments(roots) == encoded
    assert guest.compute_batch_commitment(roots) == commitment
    assert (
        guest.encode_public_input(guest.derive_public_input(roots)) == expected
    )
    assert lean_da.batch_public_input_hash(roots) == keccak256(
        b"\x16\0\0\0" + expected
    )
    assert guest.derive_public_input(iter(roots)) == guest.derive_public_input(
        roots
    )
    if count > 1:
        assert commitment != guest.compute_batch_commitment(
            list(reversed(roots))
        )
    assert commitment != guest.compute_batch_commitment(
        [*roots, roots[-1] if roots else Bytes32(bytes(32))]
    )
    assert commitment != seed


def test_flat_batch_rejects_malformed_roots():
    """Reject invalid root lists before constructing a batch statement."""
    for roots in [[b"short"], [bytes(33)]]:
        with pytest.raises(ValueError):
            guest.compute_batch_commitment(roots)
        with pytest.raises(ValueError):
            guest.derive_public_input(roots)


def test_batch_verifier_keeps_original_full_list_statement(monkeypatch):
    """Reject reordered or partial lists under the original batch proof."""
    roots = [Bytes32(bytes([i]) * 32) for i in range(5)]
    statement = lean_da.batch_public_input_hash(roots)
    calls = []

    class Backend:
        batch_commitment_scheme = "flat-v1"
        verification_key_hash = KEY
        verification_gas = 1

        def verify_batch(self, data_hash, key_hash, witness):
            calls.append((data_hash, key_hash, witness))
            return (data_hash, key_hash, witness) == (statement, KEY, WITNESS)

    monkeypatch.setattr(py_lean_pq, "leanda", Backend(), raising=False)
    assert lean_da.verify_batch(roots, KEY, WITNESS)
    assert calls == [(statement, KEY, WITNESS)]
    assert not lean_da.verify_batch([roots[4], roots[1]], KEY, WITNESS)
    assert not lean_da.verify_batch(list(reversed(roots)), KEY, WITNESS)
    assert not lean_da.verify_batch(roots, KEY, WITNESS + b"x")
    assert not lean_da.verify_batch(roots, Bytes32(bytes(32)), WITNESS)
    assert not lean_da.verify_batch([], KEY, WITNESS)


def test_empty_iterator_cannot_bypass_nonempty_batch_rule(monkeypatch):
    """Reject an empty consumed input before invoking a permissive backend."""
    calls = []

    class Backend:
        batch_commitment_scheme = "flat-v1"
        verification_key_hash = KEY
        verification_gas = 1

        def verify_batch(self, data_hash, _key_hash, _witness):
            calls.append(data_hash)
            return True

    monkeypatch.setattr(py_lean_pq, "leanda", Backend(), raising=False)
    assert not lean_da.verify_batch(iter([]), KEY, WITNESS)
    assert calls == []


@pytest.mark.parametrize("scheme", [None, "merkle-v1"])
def test_incompatible_backend_profile_is_unavailable(monkeypatch, scheme):
    """Reject missing profiles and the superseded Merkle-batch program."""

    class Backend:
        batch_commitment_scheme = scheme
        verification_key_hash = KEY
        verification_gas = 1

    monkeypatch.setattr(py_lean_pq, "leanda", Backend(), raising=False)
    with pytest.raises(lean_da.LeanDAUnavailable):
        lean_da.backend()


def test_guest_recomputes_binding_and_checks_each_challenge(monkeypatch):
    """Execute both checks for every blob without combining their residuals."""
    blob = Bytes(bytes(guest.EXTENDED_BLOB_BYTES))
    roots = [guest.compute_blob_commitment(blob)] * 2
    assert roots[0] == bytes.fromhex(
        "126948cc9e397ce920cad988d67d467dd247a86c0b2d1a30276e0b00afeaeeda"
    )
    public = guest.derive_public_input(roots)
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
    public = guest.derive_public_input([root])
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
    public = guest.derive_public_input([root])
    assert guest.run_guest(public, guest.PrivateInput([blob]))


def test_optimized_python_still_rejects_invalid_guest_witness():
    """Keep rejection checks executable when Python assertions are disabled."""
    code = """
from ethereum.crypto import lean_da_guest as guest
from ethereum_types.bytes import Bytes
blob = Bytes(b"\\x01" + bytes(guest.EXTENDED_BLOB_BYTES - 1))
root = guest.compute_blob_commitment(blob)
public = guest.derive_public_input([root])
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
    canonical = guest.derive_public_input(roots)
    supplied = replace(
        canonical, reed_solomon_challenges=(Bytes(bytes(16)),) * 2
    )
    canonical_hash = lean_da.batch_public_input_hash(roots)
    supplied_hash = keccak256(
        guest.PUBLIC_INPUT_DOMAIN + guest.encode_public_input(supplied)
    )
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

    def must_not_derive(_):
        raise RuntimeError("seed derivation belongs to the verifier")

    monkeypatch.setattr(guest, "derive_public_input", must_not_derive)
    # Zero codewords satisfy the relation for any supplied challenge. Their
    # proof is usable only when the verifier's expected public input matches.
    assert guest.run_guest(supplied, guest.PrivateInput([blob]))
