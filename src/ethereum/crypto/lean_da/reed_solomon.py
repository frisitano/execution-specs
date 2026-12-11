"""Check additive Reed–Solomon membership over the LeanDA field."""

from ethereum_types.bytes import Bytes

from ethereum.crypto.lean_da.commitments import BLOB_BYTES, EXTENDED_BLOB_BYTES
from ethereum.crypto.lean_da.field import (
    FieldElement,
    inverse_base,
    multiply_base,
)


def verify_reed_solomon_relation(blob: Bytes, challenge: Bytes) -> bool:
    """Check the EIP's additive-code membership relation for one challenge."""
    if len(blob) != EXTENDED_BLOB_BYTES or len(challenge) != 16:
        raise ValueError("invalid membership input width")
    levels = (BLOB_BYTES // 16).bit_length() - 1
    constants: list[int] = []
    for level in range(levels):
        value = 1 << level
        for constant in constants:
            value = multiply_base(value, value ^ constant)
        constants.append(value)
    inverses = [inverse_base(value) for value in constants]
    challenge_powers = [FieldElement.from_bytes(challenge)]
    for _ in range(levels - 1):
        challenge_powers.append(challenge_powers[-1].square())
    inner_product = FieldElement()
    for index in range(len(blob) // 16):
        symbol = FieldElement.from_bytes(blob[index * 16 : (index + 1) * 16])
        if symbol == FieldElement():
            continue
        value, weight = index, FieldElement(1)
        for constant, inverse, power in zip(
            constants, inverses, challenge_powers, strict=True
        ):
            scalar = multiply_base(value, inverse)
            weight = weight * (FieldElement(1) + power.scale(scalar))
            value = multiply_base(value, value ^ constant)
        inner_product = inner_product + symbol * weight
    return inner_product == FieldElement()
