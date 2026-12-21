"""Specialize the untwisted dual matrix in the clear verifier's fixed tape."""

from functools import cache

from engine import lanes

# isort: split
from binary_field import poly_mul


def checked_points(profile):
    """Check the 128 input polynomials equal the seven-coordinate basis.

    Each bit of the mask evaluates a polynomial on one Boolean assignment.
    Products must have disjoint variables. Multilinearity makes the 128
    evaluations sufficient to establish equality on arbitrary field inputs.
    """
    nodes = profile["nodes"]
    call = profile["calls"][7]
    if call[:2] != ["core.linear_map", [128, 128]] or call[3:] != [128, 4]:
        raise ValueError("unexpected linear map")
    indices = list(range(11, 4, -1))

    @cache
    def mask(i):
        kind, *args = nodes[i]
        if kind == "challenge":
            bit = indices.index(args[0])
            return sum(1 << j for j in range(128) if j >> bit & 1), 1 << bit
        if kind == "const" and args == [1]:
            return (1 << 128) - 1, 0
        if kind == "mul":
            (a, b), (c, d) = map(mask, args)
            if b & d:
                raise ValueError("linear map argument is not multilinear")
            return a & c, b | d
        if kind == "lin":
            v = r = 0
            for j, k in args[0]:
                if k != 1:
                    raise ValueError("unexpected basis coefficient")
                u, w = mask(j)
                v ^= u
                r |= w
            return v, r
        raise ValueError("unexpected linear map input")

    if len(call[2]) != 128 or any(
        a != "node" or mask(i)[0] != 1 << j for j, (a, i) in enumerate(call[2])
    ):
        raise ValueError("matrix input does not match the equality basis")
    # Output j is consumed exactly once at its j-th Frobenius power.
    # Do not let a different tape see the conjugated value as a bare leaf.
    uses = {}
    for i, node in enumerate(nodes):
        kind, *args = node
        refs = {"mul": args, "sq": args[:1], "frob": args[:1]}.get(kind, [])
        if kind == "lin":
            refs = [a for a, _ in args[0]]
        for r in refs:
            uses.setdefault(r, []).append(i)
    for _, _, args, _, _ in profile["calls"]:
        for arg in args:
            if arg[0] == "node":
                uses.setdefault(arg[1], []).append(-1)
            elif arg[1] == 7:
                raise ValueError("unexpected nested map reference")
    skip = set()
    for i, node in enumerate(nodes):
        if node[:2] != ["leaf", 7] or node[2] == 0:
            continue
        j = node[2]
        expected = ["sq", i] if j == 1 else ["frob", i, j]
        if (
            uses.get(i) != [i + 1]
            or i in profile["checks"] + profile["outputs"]
            or nodes[i + 1] != expected
        ):
            raise ValueError("unexpected use of conjugated row")
        skip.add(i + 1)
    if len(skip) != 127:
        raise ValueError("incomplete dual map")
    return indices, skip


def conjugated_rows(t, dual, coords, low_corner):
    """Compute row j after its consuming 2^j power.

    The extractor checks that applying this power to row j gives row 0.
    Row 0 is a geometric series with corrections in its first seven
    entries. Its multilinear evaluation factors over the index bits.
    """
    d = dual[-1]
    geometric = [d]
    for _ in range(127):
        geometric.append(poly_mul(geometric[-1], 2))
    error = [a ^ b for a, b in zip(dual, reversed(geometric), strict=True)]
    if any(error[7:]):
        raise ValueError("dual row does not match expected tail")
    correction = [lanes(x) for x in error[:8]]
    base = 2
    constants = []
    for _ in coords:
        constants.append((lanes(base), lanes(base ^ 1)))
        base = poly_mul(base, base)
    result = []
    for j in range(128):
        if j:
            coords = [t.mul(c, c) for c in coords]
        factors = [
            t.add(a, t.mul(b, c)) for (a, b), c in zip(constants, coords, strict=True)
        ]
        main = t.mul(lanes(d), t.product(factors))
        result.append(t.add(main, low_corner(t, correction, coords)))
    return result
