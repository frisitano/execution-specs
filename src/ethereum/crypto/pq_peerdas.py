"""
Reference algebra and commitments for the experimental PQ PeerDAS profile.

This is host computation, not a STARK verifier. The fixed dimensions and
field tower follow EIP-8479 at 3df20cb6045184b5f318669485b306d32a95f289.
"""

from functools import lru_cache

from Crypto.Hash import keccak

COLUMNS = 128
CELL_BYTES = 2048
BLOB_BYTES = 131072
DEPTH = 7
MASK64 = (1 << 64) - 1
LEAF = bytes.fromhex("17000000")
NODE = bytes.fromhex("18000000")
BATCH = bytes.fromhex("14000000")
CHALLENGE = bytes.fromhex("15000000")
PUBLIC_INPUT = bytes.fromhex("16000000")


def digest(data: bytes) -> bytes:
    """Return Keccak-256, without SHA3 padding."""
    return keccak.new(digest_bits=256, data=data).digest()


def width(data: bytes, size: int) -> None:
    """Reject an incorrectly sized byte string."""
    if not isinstance(data, bytes) or len(data) != size:
        raise ValueError("invalid byte width")


def multiply(a: int, b: int) -> int:
    """Multiply base-field elements in the polynomial basis."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
        if a >> 64:
            a ^= (1 << 64) | 0x1B
    return result


def inverse(a: int) -> int:
    """Invert a nonzero base-field element using Euclid's algorithm."""
    if not a:
        raise ValueError("division by zero")
    u, v, g, h = a, (1 << 64) | 0x1B, 1, 0
    while u != 1:
        shift = u.bit_length() - v.bit_length()
        if shift < 0:
            u, v, g, h = v, u, h, g
            shift = -shift
        u ^= v << shift
        g ^= h << shift
    while g.bit_length() > 64:
        g ^= ((1 << 64) | 0x1B) << (g.bit_length() - 65)
    return g


@lru_cache(maxsize=8192)
def scalar_table(a: int) -> tuple[tuple[int, ...], ...]:
    """Prepare a bounded nibble table for repeated scalar products."""
    return tuple(
        tuple(multiply(a, nibble << shift) for nibble in range(16))
        for shift in range(0, 64, 4)
    )


def scalar(a: int, x: int) -> int:
    """Multiply a symbol-field element by a base-field scalar."""
    tables = scalar_table(a)
    low, high = x & MASK64, x >> 64
    lo = hi = 0
    for table in tables:
        lo ^= table[low & 15]
        hi ^= table[high & 15]
        low >>= 4
        high >>= 4
    return lo | (hi << 64)


def symbol_multiply(a: int, b: int) -> int:
    """Multiply in K[Y] modulo Y squared plus t Y plus one."""
    al, ah, bl, bh = a & MASK64, a >> 64, b & MASK64, b >> 64
    hh = multiply(ah, bh)
    return (multiply(al, bl) ^ hh) | (
        (multiply(al, bh) ^ multiply(ah, bl) ^ multiply(2, hh)) << 64
    )


@lru_cache(maxsize=16)
def constants(count: int) -> tuple[int, ...]:
    """Return the subspace-polynomial normalizers."""
    result: list[int] = []
    for j in range(count):
        value = 1 << j
        for c in result:
            value = multiply(value, value ^ c)
        result.append(value)
    return tuple(result)


def subspace(x: int, count: int) -> int:
    """Evaluate the monic polynomial vanishing on the low subspace."""
    for c in constants(count):
        x = multiply(x, x ^ c)
    return x


@lru_cache(maxsize=32768)
def normalized(offset: int, level: int) -> int:
    """Evaluate the normalized subspace polynomial at an offset."""
    return multiply(
        subspace(offset, level), inverse(constants(level + 1)[level])
    )


def interpolate(values: list[int], offset: int = 0) -> list[int]:
    """Interpolate on an additive coset in the novel polynomial basis."""
    if len(values) == 1:
        return values
    half = len(values) // 2
    level = half.bit_length() - 1
    left = interpolate(values[:half], offset)
    right = interpolate(values[half:], offset ^ half)
    high = [a ^ b for a, b in zip(left, right, strict=True)]
    a = normalized(offset, level)
    return [v ^ scalar(a, h) for v, h in zip(left, high, strict=True)] + high


def evaluate(coefficients: list[int], offset: int = 0) -> list[int]:
    """Evaluate novel-basis coefficients on an additive coset."""
    if len(coefficients) == 1:
        return coefficients
    half = len(coefficients) // 2
    a = normalized(offset, half.bit_length() - 1)
    low, high = coefficients[:half], coefficients[half:]
    left = [v ^ scalar(a, h) for v, h in zip(low, high, strict=True)]
    right = [v ^ h for v, h in zip(left, high, strict=True)]
    return evaluate(left, offset) + evaluate(right, offset ^ half)


def inverse_batch(values: list[int]) -> list[int]:
    """Invert nonzero values with one base-field inversion."""
    prefixes = [1]
    for x in values:
        prefixes.append(multiply(prefixes[-1], x))
    value = inverse(prefixes[-1])
    result = [0] * len(values)
    for i in reversed(range(len(values))):
        result[i] = multiply(value, prefixes[i])
        value = multiply(value, values[i])
    return result


def recover(cells: dict[int, bytes]) -> bytes:
    """
    Recover the fixed codeword from any half of its aligned cells.

    Each cell is interpolated on its low subspace. Each low-basis
    coefficient is then a polynomial of degree below half the column
    count in s_7(X). Barycentric interpolation recovers those polynomials.
    Verify every supplied cell, including cells beyond the threshold.
    """
    if not 64 <= len(cells) <= COLUMNS:
        raise ValueError("insufficient cells")
    for i, cell in cells.items():
        if type(i) is not int or not 0 <= i < COLUMNS:
            raise ValueError("invalid column")
        width(cell, CELL_BYTES)
    indices = sorted(cells)[:64]
    points = [subspace(i * 128, 7) for i in indices]
    coefficients = [
        interpolate(
            [
                int.from_bytes(cells[i][p : p + 16], "little")
                for p in range(0, CELL_BYTES, 16)
            ],
            i * 128,
        )
        for i in indices
    ]
    denominators = []
    for i, x in enumerate(points):
        product = 1
        for j, y in enumerate(points):
            if i != j:
                product = multiply(product, x ^ y)
        denominators.append(product)
    weights = inverse_batch(denominators)
    output = []
    for col in range(COLUMNS):
        if col in indices:
            cell = cells[col]
        else:
            point = subspace(col * 128, 7)
            differences = [point ^ x for x in points]
            reciprocals = inverse_batch(differences)
            product = 1
            for x in differences:
                product = multiply(product, x)
            row = [0] * 128
            for weight, reciprocal, coeff in zip(
                weights, reciprocals, coefficients, strict=True
            ):
                factor = multiply(product, multiply(weight, reciprocal))
                for j, value in enumerate(coeff):
                    row[j] ^= scalar(factor, value)
            cell = b"".join(
                x.to_bytes(16, "little") for x in evaluate(row, col * 128)
            )
        if col in cells and cell != cells[col]:
            raise ValueError("inconsistent extra cell")
        output.append(cell)
    return b"".join(output)


def extend(blob: bytes) -> bytes:
    """Extend a systematic blob using the fixed binary-field code."""
    width(blob, BLOB_BYTES)
    return recover(
        {i: blob[i * CELL_BYTES : (i + 1) * CELL_BYTES] for i in range(64)}
    )


def tree(data: bytes) -> list[list[bytes]]:
    """Build the domain-separated Merkle tree from fixed-size cells."""
    width(data, COLUMNS * CELL_BYTES)
    levels = [
        [
            digest(LEAF + data[i : i + CELL_BYTES])
            for i in range(0, len(data), CELL_BYTES)
        ]
    ]
    while len(levels[-1]) > 1:
        nodes = levels[-1]
        levels.append(
            [
                digest(NODE + nodes[i] + nodes[i + 1])
                for i in range(0, len(nodes), 2)
            ]
        )
    return levels


def root(data: bytes) -> bytes:
    """Return the full blob commitment."""
    return tree(data)[-1][0]


def path(data: bytes, index: int) -> tuple[bytes, ...]:
    """Return siblings in leaf-to-root order."""
    if not 0 <= index < COLUMNS:
        raise ValueError("invalid column")
    return tuple(
        nodes[(index >> level) ^ 1]
        for level, nodes in enumerate(tree(data)[:-1])
    )


def path_root(cell: bytes, index: int, siblings: tuple[bytes, ...]) -> bytes:
    """Authenticate a fixed-size cell at its column index."""
    width(cell, CELL_BYTES)
    if type(index) is not int or not 0 <= index < COLUMNS:
        raise ValueError("invalid column")
    if len(siblings) != DEPTH:
        raise ValueError("invalid path depth")
    for sibling in siblings:
        width(sibling, 32)
    value = digest(LEAF + cell)
    for level, sibling in enumerate(siblings):
        value = digest(
            NODE + (sibling + value if index >> level & 1 else value + sibling)
        )
    return value


def encode_roots(roots: tuple[bytes, ...]) -> bytes:
    """Encode the ordered roots with the proposal's count prefix."""
    for commitment in roots:
        width(commitment, 32)
    return len(roots).to_bytes(8, "little") + b"".join(roots)


def public_input(roots: tuple[bytes, ...]) -> bytes:
    """Derive the batch's public-input digest and both challenges."""
    encoded = encode_roots(roots)
    return digest(
        PUBLIC_INPUT + digest(BATCH + encoded) + digest(CHALLENGE + encoded)
    )


def verify_relation(data: bytes, challenge: int) -> bool:
    """Check the guest's probabilistic relation without combining residuals."""
    width(data, COLUMNS * CELL_BYTES)
    coefficients = [1]
    power = challenge
    for _ in range(13):
        coefficients += [symbol_multiply(x, power) for x in coefficients]
        power = symbol_multiply(power, power)
    weights = evaluate(coefficients + [0] * 8192)
    total = 0
    for i, weight in enumerate(weights):
        symbol = int.from_bytes(data[16 * i : 16 * (i + 1)], "little")
        total ^= symbol_multiply(symbol, weight)
    return total == 0
