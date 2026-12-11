"""Check field representation and arithmetic independently of the guest."""

from dataclasses import FrozenInstanceError
from random import Random

import pytest
from ethereum_types.bytes import Bytes

from ethereum.crypto.lean_da.field import (
    FieldElement,
    inverse_base,
    multiply_base,
)


def polynomial_product(left, right):
    """Reduce a carryless product using polynomial long division."""
    product = 0
    for bit in range(64):
        if right & (1 << bit):
            product ^= left << bit
    modulus = (1 << 64) | 0x1B
    while product.bit_length() > 64:
        product ^= modulus << (product.bit_length() - 65)
    return product


def test_field_arithmetic_and_encoding():
    """Compare both limbs against an independent polynomial oracle."""
    random = Random(8479)
    for _ in range(32):
        a, b, c, d = (random.getrandbits(64) for _ in range(4))
        left, right = FieldElement(a, b), FieldElement(c, d)
        ac = polynomial_product(a, c)
        bd = polynomial_product(b, d)
        expected = FieldElement(
            ac ^ bd,
            polynomial_product(a, d)
            ^ polynomial_product(b, c)
            ^ polynomial_product(2, bd),
        )
        assert left * right == expected
        assert left + right == FieldElement(a ^ c, b ^ d)
        assert left.scale(c) == FieldElement(ac, polynomial_product(b, c))
        assert left.square() == left * left
        encoded = Bytes(a.to_bytes(8, "little") + b.to_bytes(8, "little"))
        assert left.to_bytes() == encoded
        assert FieldElement.from_bytes(encoded) == left
        assert multiply_base(a, inverse_base(a)) == 1
    assert FieldElement(0, 1).square() == FieldElement(1, 2)
    assert multiply_base(1 << 63, 2) == 0x1B


def test_field_values_are_immutable():
    """Keep aliases stable across arithmetic and reject mutation."""
    value = FieldElement(3, 7)
    alias = value
    value += FieldElement(1)
    assert alias == FieldElement(3, 7)
    assert value == FieldElement(2, 7)
    with pytest.raises(FrozenInstanceError):
        alias.c0 = 0


@pytest.mark.parametrize("value", [-1, 1 << 64])
def test_reject_noncanonical_coefficients(value):
    """Reject out-of-range values before arithmetic can loop or truncate."""
    for args in [(value, 0), (0, value)]:
        with pytest.raises(ValueError):
            FieldElement(*args)
        with pytest.raises(ValueError):
            multiply_base(*args)
    with pytest.raises(ValueError):
        inverse_base(value)
    with pytest.raises(ValueError):
        FieldElement(1).scale(value)


def test_reject_invalid_encodings_and_zero_inverse():
    """Require exact symbol width and a nonzero divisor."""
    for width in [0, 15, 17]:
        with pytest.raises(ValueError):
            FieldElement.from_bytes(Bytes(bytes(width)))
    with pytest.raises(ValueError):
        inverse_base(0)
