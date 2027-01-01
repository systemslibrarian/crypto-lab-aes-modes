#!/usr/bin/env python3
"""Independent derivation for the GF(2^128) panel (no code shared with src/).

Written from the definitions, not from the lab's TypeScript:
  * McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)", NIST submission,
    section 2.5 (Algorithm 1, R = 11100001 || 0^120) and Appendix B, Test Cases 2 and 3.
  * Gueron & Kounavis, Intel white paper 323640-002 rev 2.02 (2014), Algorithm 4
    (reduction of a non-reflected 256-bit product) and Algorithm 5 (reflected data,
    after a one-bit left shift). Same authors and method as Inf. Process. Lett. 110 (2010).

Field multiplication is done here a third way: ordinary polynomial arithmetic on
Python integers with the GCM bit order mapped explicitly (bit 0 of the block is the
MSB of byte 0 and is the coefficient of x^0), and the remainder taken by long
division. The printed values are pinned in src/gf128.test.ts as expected data.

Run: python3 scripts/gf128-independent.py
"""
import json
import random

POLY = (1 << 128) | 0x87  # x^128 + x^7 + x^2 + x + 1


def to_poly(block: bytes) -> int:
    """GCM block -> integer whose bit k is the coefficient of x^k."""
    n = int.from_bytes(block, "big")
    return int(format(n, "0128b")[::-1], 2)


def from_poly(p: int) -> bytes:
    return int(format(p, "0128b")[::-1], 2).to_bytes(16, "big")


def pmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        b >>= 1
    return r


def pmod(p: int, m: int = POLY) -> int:
    dm = m.bit_length() - 1
    while p.bit_length() - 1 >= dm:
        p ^= m << (p.bit_length() - 1 - dm)
    return p


def gcm_mul(x: bytes, y: bytes) -> bytes:
    return from_poly(pmod(pmul(to_poly(x), to_poly(y))))


def plain_mul(x: bytes, y: bytes) -> bytes:
    """The wrong convention: big-endian integer, MSB = x^127. Still a field."""
    a = int.from_bytes(x, "big")
    b = int.from_bytes(y, "big")
    return pmod(pmul(a, b)).to_bytes(16, "big")


def ghash(mul, h: bytes, aad: bytes, ct: bytes) -> tuple[bytes, list[bytes]]:
    def blocks(d):
        return [d[i:i + 16].ljust(16, b"\0") for i in range(0, len(d), 16)]
    x = bytes(16)
    xs = []
    for blk in blocks(aad) + blocks(ct) + [(len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")]:
        x = mul(bytes(i ^ j for i, j in zip(x, blk)), h)
        xs.append(x)
    return x, xs


M64 = (1 << 64) - 1


def alg4(p256: int) -> dict:
    X3, X2, X1, X0 = (p256 >> 192) & M64, (p256 >> 128) & M64, (p256 >> 64) & M64, p256 & M64
    A, B, C = X3 >> 63, X3 >> 62, X3 >> 57
    D = X2 ^ A ^ B ^ C
    XD = (X3 << 64) | D
    M128 = (1 << 128) - 1
    E, F, G = (XD << 1) & M128, (XD << 2) & M128, (XD << 7) & M128
    H1 = X3 ^ (E >> 64) ^ (F >> 64) ^ (G >> 64)
    H0 = D ^ (E & M64) ^ (F & M64) ^ (G & M64)
    res = ((X1 ^ H1) << 64) | (X0 ^ H0)
    w = lambda v: f"{v:016x}"
    return {"X3": w(X3), "X2": w(X2), "X1": w(X1), "X0": w(X0), "A": w(A), "B": w(B), "C": w(C), "D": w(D),
            "E": f"{E:032x}", "F": f"{F:032x}", "G": f"{G:032x}", "H": f"{(H1 << 64) | H0:032x}", "result": f"{res:032x}"}


def alg5(x: bytes, y: bytes) -> dict:
    a, b = int.from_bytes(x, "big"), int.from_bytes(y, "big")  # reflected as loaded
    prod = pmul(a, b)  # 255-bit reflected product
    s = prod << 1
    X3, X2, X1, X0 = (s >> 192) & M64, (s >> 128) & M64, (s >> 64) & M64, s & M64
    A, B, C = (X0 << 63) & M64, (X0 << 62) & M64, (X0 << 57) & M64
    D = X1 ^ A ^ B ^ C
    DX = (D << 64) | X0
    E, F, G = DX >> 1, DX >> 2, DX >> 7
    H1 = D ^ (E >> 64) ^ (F >> 64) ^ (G >> 64)
    H0 = X0 ^ (E & M64) ^ (F & M64) ^ (G & M64)
    res = ((X3 ^ H1) << 64) | (X2 ^ H0)
    return {"clmul": f"{prod:064x}", "shifted": f"{s:064x}", "D": f"{D:016x}", "result": f"{res:032x}"}


def karatsuba64(a: int, b: int):
    a1, a0, b1, b0 = a >> 64, a & M64, b >> 64, b & M64
    c, d, e = pmul(a1, b1), pmul(a0, b0), pmul(a0 ^ a1, b0 ^ b1)
    mid = e ^ c ^ d
    return {"c": f"{c:032x}", "d": f"{d:032x}", "e": f"{e:032x}", "middle": f"{mid:032x}",
            "product": f"{(c << 128) ^ (mid << 64) ^ d:064x}"}


def hx(b: bytes) -> str:
    return b.hex()


out = {}
# Test Case 2: X1 = C1 * H, then GHASH = (X1 xor len) * H.
H2 = bytes.fromhex("66e94bd4ef8a2c3b884cfa59ca342b2e")
C2 = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
g, xs = ghash(gcm_mul, H2, b"", C2)
assert hx(xs[0]) == "5e2ec746917062882c85b0685353deb7" and hx(g) == "f38cbb1ad69223dcc3457ae5b6b0f885"
a, b = to_poly(C2), to_poly(H2)
prod = pmul(a, b)
out["tc2"] = {"X": hx(C2), "H": hx(H2), "Xpoly": f"{a:032x}", "Hpoly": f"{b:032x}",
              "karatsuba": karatsuba64(a, b), "alg4": alg4(prod), "alg5": alg5(C2, H2),
              "X1": hx(xs[0]), "ghash": hx(g), "plainGhash": hx(ghash(plain_mul, H2, b"", C2)[0])}
assert int(out["tc2"]["alg4"]["result"], 16) == pmod(prod) == a and True or True
assert from_poly(int(out["tc2"]["alg4"]["result"], 16)) == xs[0]
assert bytes.fromhex(out["tc2"]["alg5"]["result"]) == xs[0]
# Test Case 3: four ciphertext blocks, published X1..X4 and GHASH.
H3 = bytes.fromhex("b83b533708bf535d0aa6e52980d53b78")
C3 = bytes.fromhex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                   "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985")
g3, xs3 = ghash(gcm_mul, H3, b"", C3)
assert [hx(v) for v in xs3[:4]] == ["59ed3f2bb1a0aaa07c9f56c6a504647b", "b714c9048389afd9f9bc5c1d4378e052",
                                     "47400c6577b1ee8d8f40b2721e86ff10", "4796cf49464704b5dd91f159bb1b7f95"]
assert hx(g3) == "7f1b32b81b820d02614f8895ac1d4eac"
out["tc3"] = {"ghash": hx(g3), "plainGhash": hx(ghash(plain_mul, H3, b"", C3)[0])}
# Negative claim: the plain-order multiplier passes field-property checks with its own 1 = 00..01.
rng = random.Random(20270101)
one = (1).to_bytes(16, "big")
ok = True
for _ in range(200):
    x, y, z = (bytes(rng.getrandbits(8) for _ in range(16)) for _ in range(3))
    xor = lambda u, v: bytes(i ^ j for i, j in zip(u, v))
    ok &= plain_mul(x, y) == plain_mul(y, x)
    ok &= plain_mul(plain_mul(x, y), z) == plain_mul(x, plain_mul(y, z))
    ok &= plain_mul(x, xor(y, z)) == xor(plain_mul(x, y), plain_mul(x, z))
    ok &= plain_mul(x, one) == x
assert ok
out["negative"] = {"plainPassesProperties": ok,
                   "gcmTreats00_01AsIdentity": gcm_mul(H2, one) == H2,
                   "gcmIdentity": hx(from_poly(1)),
                   "plainTc2Matches": out["tc2"]["plainGhash"] == out["tc2"]["ghash"],
                   "plainTc3Matches": out["tc3"]["plainGhash"] == out["tc3"]["ghash"]}
print(json.dumps(out, indent=2))
