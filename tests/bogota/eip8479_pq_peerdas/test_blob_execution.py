"""Test execution wiring; the guest backend here is explicitly test-only."""

import pytest
from execution_testing import (
    Account,
    Alloc,
    Block,
    BlockchainTestFiller,
    BlockException,
    Environment,
    Frame,
    Hash,
    Op,
    Transaction,
)

REFERENCE_SPEC_GIT_PATH = "EIPS/eip-8479.md"
REFERENCE_SPEC_VERSION = "3df20cb6045184b5f318669485b306d32a95f289"

ROOT = Hash(
    "0x126948cc9e397ce920cad988d67d467dd247a86c0b2d1a30276e0b00afeaeeda"
)
KEY = Hash(0x4242)
PROOF = b"TEST ONLY LeanDA aggregate fixture; not a STARK"
VERIFIER = 0x81A4


class FixtureVerifier:
    """Accept one claim fixture only, without any cryptographic assertion."""

    verification_key_hash = bytes(KEY)
    verification_gas = 12345

    def verify_batch(self, public_input_hash, key_hash, witness):
        """Match only the fixed batch fixture."""
        from ethereum_types.bytes import Bytes32

        from ethereum.crypto import lean_da

        return (public_input_hash, key_hash, witness) == (
            lean_da.batch_public_input_hash([Bytes32(bytes(ROOT))]),
            bytes(KEY),
            PROOF,
        )

    def verify_aggregate(self, claims, witness):
        """Match only the registered root claim and aggregate fixture."""
        return (
            list(claims) == [(0x12, bytes(ROOT), bytes(KEY))]
            and witness == PROOF
        )


@pytest.mark.parametrize(
    "valid_proof",
    [True, pytest.param(False, marks=pytest.mark.exception_test)],
)
@pytest.mark.parametrize("max_fee", [10**18, 10**18 + 1])
@pytest.mark.valid_from("Bogota")
def test_native_blobhash_with_assumed_guest_api(
    blockchain_test: BlockchainTestFiller,
    pre: Alloc,
    monkeypatch,
    valid_proof: bool,
    max_fee: int,
):
    """Execute a signed blob transaction and reject a bad aggregate."""
    from ethereum.crypto import aggregation
    from ethereum.crypto.lean_da import verifier

    fixture = FixtureVerifier()
    monkeypatch.setattr(
        verifier,
        "verification_key_hash",
        lambda: fixture.verification_key_hash,
    )
    monkeypatch.setattr(
        verifier, "verification_gas", lambda: fixture.verification_gas
    )
    monkeypatch.setattr(verifier, "verify_batch", fixture.verify_batch)
    monkeypatch.setattr(
        aggregation, "verify_recursive", fixture.verify_aggregate
    )
    sender = pre.fund_eoa()
    target = pre.deploy_contract(Op.SSTORE(0, Op.BLOBHASH(0)))
    tx = Transaction(
        sender=sender,
        max_fee=max_fee,
        blob_commitments=[ROOT],
        frames=[
            Frame.proof(sender),
            Frame(
                mode=3,
                target=VERIFIER,
                gas_limit=12445,
                state_gas_limit=0,
                data=bytes(KEY) + bytes(ROOT),
                stripped_proof_length=0,
            ),
            Frame.verify(),
            Frame.sender(target=target),
        ],
    )
    blockchain_test(
        pre=pre,
        genesis_environment=Environment(),
        blocks=[
            Block(
                txs=[tx],
                dependency_proof=PROOF if valid_proof else PROOF + b"x",
                exception=None
                if valid_proof
                else BlockException.INVALID_DEPENDENCY_PROOF,
            )
        ],
        post={
            target: Account(
                storage={0: int.from_bytes(b"\x02" + bytes(ROOT)[1:], "big")}
                if valid_proof
                else {}
            )
        },
    )


def install_fixture_verifier():
    """Install test-only operations in an isolated fixture consumer process."""
    from ethereum.crypto import aggregation
    from ethereum.crypto.lean_da import verifier

    fixture = FixtureVerifier()
    verifier.verification_key_hash = lambda: fixture.verification_key_hash
    verifier.verification_gas = lambda: fixture.verification_gas
    verifier.verify_batch = fixture.verify_batch
    aggregation.verify_recursive = fixture.verify_aggregate
