"""Use GF(2^64) and its quadratic extension Y² = 1 + tY."""

from dataclasses import dataclass
from typing import Final, final

from ethereum_types.bytes import Bytes

FIELD_MASK: Final[int] = 2**64 - 1


@final
@dataclass(frozen=True)
class FieldElement:
    """Represent c0 + c1 Y with little-endian 64-bit coefficients."""

    c0: int = 0
    c1: int = 0

    def __post_init__(self) -> None:
        """Require canonical base-field coefficients."""
        if not (0 <= self.c0 <= FIELD_MASK and 0 <= self.c1 <= FIELD_MASK):
            raise ValueError("invalid field coefficient")

    @classmethod
    def from_bytes(cls, data: Bytes) -> "FieldElement":
        """Decode one canonical 16-byte symbol."""
        if len(data) != 16:
            raise ValueError("invalid field element width")
        return cls(
            int.from_bytes(data[:8], "little"),
            int.from_bytes(data[8:], "little"),
        )

    def to_bytes(self) -> Bytes:
        """Encode the low coefficient followed by the high coefficient."""
        return Bytes(
            self.c0.to_bytes(8, "little") + self.c1.to_bytes(8, "little")
        )

    def __add__(self, other: "FieldElement") -> "FieldElement":
        """Add coefficients in characteristic two."""
        return FieldElement(self.c0 ^ other.c0, self.c1 ^ other.c1)

    def __mul__(self, other: "FieldElement") -> "FieldElement":
        """Multiply modulo Y² + tY + 1."""
        low = multiply_base(self.c0, other.c0)
        high = multiply_base(self.c1, other.c1)
        cross = multiply_base(self.c0 ^ self.c1, other.c0 ^ other.c1)
        return FieldElement(
            low ^ high, cross ^ low ^ high ^ multiply_base(2, high)
        )

    def scale(self, scalar: int) -> "FieldElement":
        """Multiply both coefficients by a base-field scalar."""
        if not 0 <= scalar <= FIELD_MASK:
            raise ValueError("invalid field scalar")
        return FieldElement(
            multiply_base(scalar, self.c0), multiply_base(scalar, self.c1)
        )

    def square(self) -> "FieldElement":
        """Square this extension-field element."""
        return self * self


def multiply_base(left: int, right: int) -> int:
    """Multiply canonical base-field elements modulo t⁶⁴ + t⁴ + t³ + t + 1."""
    if not (0 <= left <= FIELD_MASK and 0 <= right <= FIELD_MASK):
        raise ValueError("invalid base-field element")
    result = 0
    while right:
        if right & 1:
            result ^= left
        right >>= 1
        left <<= 1
        if left >> 64:
            left ^= (1 << 64) | 0x1B
    return result


def inverse_base(value: int) -> int:
    """Invert a nonzero canonical base-field element."""
    if not 0 < value <= FIELD_MASK:
        raise ValueError("invalid nonzero base-field element")
    result = 1
    exponent = 2**64 - 2
    while exponent:
        if exponent & 1:
            result = multiply_base(result, value)
        value = multiply_base(value, value)
        exponent >>= 1
    return result
