#!/usr/bin/env python3
"""Counted branch-free IEEE-754 binary32/binary64 programs whose execution is their cap.

Each operation is one straight-line program over the published integer primitives
(integer_caps_by_width of hashsmash-operation-gate-caps-v6 at fixed widths, plus its
full_product construction). Every primitive invocation adds its cap to a counter;
the published cap is that total. Values are tainted `Word`s: any Python truth test,
indexing, comparison or arithmetic on data raises, so the program cannot branch on
data. Fixed field extraction, concatenation, constant shifts and complements are
wiring (cap 0), as in v6. The verifier runs the SAME program objects on semantic
vectors and asserts the charged trace is identical for every input.

NaN rule (guaranteed and tested exactly): every operation whose IEEE/Wasm result is
NaN returns the positive canonical NaN (exponent all ones, top fraction bit only).
This is a canonical NaN, hence valid under Wasm's NaN propagation rules for every
input. abs/neg/copysign/reinterpret remain bitwise (v6). Rounding is
round-to-nearest-even with subnormal inputs and outputs.
"""

from __future__ import annotations

from fractions import Fraction
from functools import lru_cache
import math
from pathlib import Path
import random
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import counted_float_lowering_v6 as v6_float  # noqa: E402
from scripts import reference_operation_gate_caps_v6 as v6  # noqa: E402
from verifier.errors import VerificationError  # noqa: E402

SEED = 20261130
X = 16  # two's-complement exponent register width


class Word:
    """A data value of fixed width that refuses every data-dependent Python use."""

    __slots__ = ("_value", "width")
    __hash__ = None

    def __init__(self, value: int, width: int):
        if type(value) is not int or type(width) is not int or width < 1 or not 0 <= value < (1 << width):
            raise VerificationError("word value outside its width")
        self._value, self.width = value, width

    def _refuse(self, *args):
        raise TypeError("data-dependent Python operation on a counted word")

    __bool__ = __index__ = __int__ = __float__ = _refuse
    __eq__ = __ne__ = __lt__ = __le__ = __gt__ = __ge__ = _refuse
    __add__ = __radd__ = __sub__ = __rsub__ = __mul__ = __rmul__ = _refuse
    __and__ = __rand__ = __or__ = __ror__ = __xor__ = __rxor__ = _refuse
    __lshift__ = __rshift__ = __invert__ = __neg__ = __getitem__ = _refuse


@lru_cache(maxsize=None)
def _integer_caps(width: int) -> dict:
    return v6.integer_caps(width)


@lru_cache(maxsize=None)
def _product_cap(left: int, right: int) -> int:
    return v6.full_product_cap(left, right)


def _power_of_two(width: int) -> None:
    if width & (width - 1):
        raise VerificationError("variable shifts are used only at power-of-two widths")


class Program:
    """One counted execution. Charged primitives append (op, width, cap) to the trace."""

    def __init__(self):
        self.count = 0
        self.trace: list[tuple[str, int, int]] = []

    def _charge(self, operation: str, width: int, cap: int | None = None):
        cap = _integer_caps(width)[operation] if cap is None else cap
        self.count += cap
        self.trace.append((operation, width, cap))

    # -- free wiring ---------------------------------------------------------------
    @staticmethod
    def const(value: int, width: int) -> Word:
        return Word(value % (1 << width), width)

    @staticmethod
    def _w(value, width):
        if isinstance(value, Word):
            if value.width != width:
                raise VerificationError(f"width mismatch {value.width} != {width}")
            return value
        if type(value) is not int:
            raise VerificationError("operand must be a word or a static constant")
        return Program.const(value, width)

    @staticmethod
    def bits(x: Word, low: int, count: int) -> Word:
        return Word((x._value >> low) & ((1 << count) - 1), count)

    @staticmethod
    def bit(x: Word, index: int) -> Word:
        return Program.bits(x, index, 1)

    @staticmethod
    def cat(*parts: Word) -> Word:
        value, width = 0, 0
        for part in parts:
            value, width = (value << part.width) | part._value, width + part.width
        return Word(value, width)

    @staticmethod
    def zext(x: Word, width: int) -> Word:
        if width < x.width:
            raise VerificationError("zero extension cannot narrow")
        return Word(x._value, width)

    @staticmethod
    def shl_k(x: Word, amount: int, width: int | None = None) -> Word:
        width = x.width if width is None else width
        return Word((x._value << amount) & ((1 << width) - 1), width)

    @staticmethod
    def sar1(x: Word) -> Word:
        return Program.cat(Program.bit(x, x.width - 1), Program.bits(x, 1, x.width - 1))

    def not_(self, x: Word) -> Word:
        self._charge("not", x.width)
        return Word(x._value ^ ((1 << x.width) - 1), x.width)

    # -- charged primitives ----------------------------------------------------------
    def and_(self, a, b, width=1):
        a, b = self._w(a, width), self._w(b, width)
        self._charge("and", width)
        return Word(a._value & b._value, width)

    def or_(self, a, b, width=1):
        a, b = self._w(a, width), self._w(b, width)
        self._charge("or", width)
        return Word(a._value | b._value, width)

    def xor(self, a, b, width=1):
        a, b = self._w(a, width), self._w(b, width)
        self._charge("xor", width)
        return Word(a._value ^ b._value, width)

    def any_(self, *flags):
        result = flags[0]
        for flag in flags[1:]:
            result = self.or_(result, flag)
        return result

    def add(self, a, b, width):
        a, b = self._w(a, width), self._w(b, width)
        self._charge("add", width)
        return Word((a._value + b._value) & ((1 << width) - 1), width)

    def sub(self, a, b, width):
        a, b = self._w(a, width), self._w(b, width)
        self._charge("subtract", width)
        return Word((a._value - b._value) & ((1 << width) - 1), width)

    def eq(self, a, b, width):
        a, b = self._w(a, width), self._w(b, width)
        self._charge("equal", width)
        return Word(int(a._value == b._value), 1)

    def ult(self, a, b, width):
        a, b = self._w(a, width), self._w(b, width)
        self._charge("unsigned_compare", width)
        return Word(int(a._value < b._value), 1)

    def slt(self, a, b, width):
        a, b = self._w(a, width), self._w(b, width)
        self._charge("signed_compare", width)
        signed = lambda v: v - (1 << width) if v >> (width - 1) else v
        return Word(int(signed(a._value) < signed(b._value)), 1)

    def select(self, condition, when_true, when_false, width):
        condition = self._w(condition, 1)
        when_true, when_false = self._w(when_true, width), self._w(when_false, width)
        self._charge("select", width)
        return when_true if condition._value else when_false

    def shl(self, x: Word, amount: Word, width: int) -> Word:
        """Variable logical left shift by (amount mod width); width is a power of two."""
        _power_of_two(width)
        x = self._w(x, width)
        self._charge("variable_logical_shift", width)
        return Word((x._value << (amount._value % width)) & ((1 << width) - 1), width)

    def shr(self, x: Word, amount: Word, width: int) -> Word:
        """Variable logical right shift by (amount mod width); width is a power of two."""
        _power_of_two(width)
        x = self._w(x, width)
        self._charge("variable_logical_shift", width)
        return Word(x._value >> (amount._value % width), width)

    def clz(self, x: Word) -> Word:
        self._charge("clz", x.width)
        out = math.ceil(math.log2(x.width + 1))
        return Word(x.width - x._value.bit_length(), out)

    def mul_full(self, a: Word, b: Word) -> Word:
        cap = _product_cap(a.width, b.width)
        self._charge("full_product", a.width + b.width, cap)
        return Word(a._value * b._value, a.width + b.width)


# -- formats -------------------------------------------------------------------------

class Fmt:
    def __init__(self, width: int):
        self.W = width
        self.E, self.M = (8, 23) if width == 32 else (11, 52)
        self.P = self.M + 1
        self.B = (1 << (self.E - 1)) - 1
        self.R = 64 if width == 32 else 128
        self.INF = ((1 << self.E) - 1) << self.M
        self.QNAN = self.INF | (1 << (self.M - 1))
        self.name = f"f{width}"


F32, F64 = Fmt(32), Fmt(64)
FORMATS = {32: F32, 64: F64}


def _log2(width: int) -> int:
    _power_of_two(width)
    return width.bit_length() - 1


def unpack(p: Program, f: Fmt, x: Word) -> dict:
    s = p.bit(x, f.W - 1)
    e = p.bits(x, f.M, f.E)
    fraction = p.bits(x, 0, f.M)
    ez = p.eq(e, 0, f.E)
    emax = p.eq(e, (1 << f.E) - 1, f.E)
    fz = p.eq(fraction, 0, f.M)
    return {
        "s": s,
        "nan": p.and_(emax, p.not_(fz)),
        "inf": p.and_(emax, fz),
        "zero": p.and_(ez, fz),
        "sig": p.cat(p.not_(ez), fraction),
        "exp": p.zext(p.or_(e, p.zext(ez, f.E), f.E), X),
        "e": e,
    }


def normalize(p: Program, x: Word) -> tuple[Word, Word]:
    lz = p.clz(x)
    norm = p.shl(x, p.bits(lz, 0, _log2(x.width)), x.width)
    return norm, p.zext(lz, X)


def sticky_shr(p: Program, x: Word, amount: Word) -> Word:
    shifted = p.shr(x, amount, x.width)
    lost = p.not_(p.eq(p.shl(shifted, amount, x.width), x, x.width))
    return p.cat(p.bits(shifted, 1, x.width - 1), p.or_(p.bit(shifted, 0), lost))


def round_pack(p: Program, f: Fmt, s: Word, exp: Word, sig: Word) -> Word:
    """Round value sig/2^(R-1) * 2^(exp-B) (sig normalized, nonzero) to f, RNE."""
    R = sig.width
    need = p.slt(exp, 1, X)
    amount = p.select(need, p.sub(1, exp, X), 0, X)
    amount = p.select(p.ult(R - 1, amount, X), R - 1, amount, X)
    sig2 = sticky_shr(p, sig, p.bits(amount, 0, _log2(R)))
    exp2 = p.select(need, 1, exp, X)
    mant = p.bits(sig2, R - f.P, f.P)
    guard = p.bit(sig2, R - f.P - 1)
    sticky = p.not_(p.eq(p.bits(sig2, 0, R - f.P - 1), 0, R - f.P - 1))
    up = p.and_(guard, p.or_(sticky, p.bit(mant, 0)))
    rounded = p.add(p.zext(mant, f.P + 1), p.zext(up, f.P + 1), f.P + 1)
    width = X + f.M
    packed = p.add(p.shl_k(p.zext(p.sub(exp2, 1, X), width), f.M), p.zext(rounded, width), width)
    overflow = p.not_(p.ult(packed, f.INF, width))
    magnitude = p.select(overflow, f.INF, p.bits(packed, 0, f.W - 1), f.W - 1)
    return p.cat(s, magnitude)


def finish(p, f, finite, *, zero=None, zero_word=None, inf=None, inf_sign=None, nan=None):
    result = finite
    if zero is not None:
        result = p.select(zero, zero_word, result, f.W)
    if inf is not None:
        result = p.select(inf, p.cat(inf_sign, p.const(f.INF, f.W - 1)), result, f.W)
    if nan is not None:
        result = p.select(nan, f.QNAN, result, f.W)
    return result


def signed_zero(p, f, sign):
    return p.cat(sign, p.const(0, f.W - 1))


# -- arithmetic ------------------------------------------------------------------------

def add_sub(p: Program, f: Fmt, a: Word, b: Word, *, subtract: bool) -> Word:
    A, Bv = unpack(p, f, a), unpack(p, f, b)
    sb = p.not_(Bv["s"]) if subtract else Bv["s"]
    nan = p.any_(A["nan"], Bv["nan"], p.and_(p.and_(A["inf"], Bv["inf"]), p.xor(A["s"], sb)))
    inf = p.or_(A["inf"], Bv["inf"])
    inf_sign = p.select(A["inf"], A["s"], sb, 1)
    swap = p.ult(p.bits(a, 0, f.W - 1), p.bits(b, 0, f.W - 1), f.W - 1)
    s_big = p.select(swap, sb, A["s"], 1)
    s_small = p.select(swap, A["s"], sb, 1)
    e_big = p.select(swap, Bv["exp"], A["exp"], X)
    e_small = p.select(swap, A["exp"], Bv["exp"], X)
    m_big = p.select(swap, Bv["sig"], A["sig"], f.P)
    m_small = p.select(swap, A["sig"], Bv["sig"], f.P)
    R, up = f.R, f.R - 3 - f.M
    big = p.shl_k(p.zext(m_big, R), up)
    small = p.shl_k(p.zext(m_small, R), up)
    diff = p.sub(e_big, e_small, X)
    diff = p.select(p.ult(R - 1, diff, X), R - 1, diff, X)
    small = sticky_shr(p, small, p.bits(diff, 0, _log2(R)))
    total = p.select(p.xor(s_big, s_small), p.sub(big, small, R), p.add(big, small, R), R)
    zero = p.eq(total, 0, R)
    norm, lz = normalize(p, total)
    finite = round_pack(p, f, s_big, p.sub(p.add(e_big, 2, X), lz, X), norm)
    return finish(p, f, finite, zero=zero, zero_word=signed_zero(p, f, p.and_(A["s"], sb)),
                  inf=inf, inf_sign=inf_sign, nan=nan)


def mul(p: Program, f: Fmt, a: Word, b: Word) -> Word:
    A, Bv = unpack(p, f, a), unpack(p, f, b)
    s = p.xor(A["s"], Bv["s"])
    nan = p.any_(A["nan"], Bv["nan"], p.and_(A["inf"], Bv["zero"]), p.and_(A["zero"], Bv["inf"]))
    product = p.mul_full(A["sig"], Bv["sig"])
    norm, lz = normalize(p, p.zext(product, f.R))
    exp = p.sub(p.sub(p.add(A["exp"], Bv["exp"], X), f.B + 2 * f.M - f.R + 1, X), lz, X)
    finite = round_pack(p, f, s, exp, norm)
    return finish(p, f, finite, zero=p.or_(A["zero"], Bv["zero"]), zero_word=signed_zero(p, f, s),
                  inf=p.or_(A["inf"], Bv["inf"]), inf_sign=s, nan=nan)


def _normalized_significand(p, f, A, register):
    """Normalized P-bit significand and its exponent e' with value = m * 2^(e'-B-M)."""
    norm, lz = normalize(p, p.zext(A["sig"], register))
    exp = p.sub(p.add(A["exp"], register - f.P, X), lz, X)
    return p.bits(norm, register - f.P, f.P), exp


def div(p: Program, f: Fmt, a: Word, b: Word) -> Word:
    A, Bv = unpack(p, f, a), unpack(p, f, b)
    s = p.xor(A["s"], Bv["s"])
    nan = p.any_(A["nan"], Bv["nan"], p.and_(A["inf"], Bv["inf"]), p.and_(A["zero"], Bv["zero"]))
    register = f.W
    ma, ea = _normalized_significand(p, f, A, register)
    mb, eb = _normalized_significand(p, f, Bv, register)
    width, Q = f.P + 1, f.P + 2
    rem, divisor, quotient = p.zext(ma, width), p.zext(mb, width), p.const(0, Q)
    for _ in range(Q):
        ge = p.not_(p.ult(rem, divisor, width))
        rem = p.select(ge, p.sub(rem, divisor, width), rem, width)
        quotient = p.cat(p.bits(quotient, 0, Q - 1), ge)
        rem = p.shl_k(rem, 1)
    sticky = p.not_(p.eq(rem, 0, width))
    norm, lz = normalize(p, p.zext(p.cat(quotient, sticky), f.R))
    exp = p.sub(p.add(p.sub(ea, eb, X), f.B + f.R - 1 - Q, X), lz, X)
    finite = round_pack(p, f, s, exp, norm)
    return finish(p, f, finite, zero=p.or_(A["zero"], Bv["inf"]), zero_word=signed_zero(p, f, s),
                  inf=p.or_(A["inf"], Bv["zero"]), inf_sign=s, nan=nan)


def sqrt(p: Program, f: Fmt, a: Word) -> Word:
    A = unpack(p, f, a)
    nan = p.or_(A["nan"], p.and_(A["s"], p.not_(A["zero"])))
    m, e = _normalized_significand(p, f, A, f.W)
    t = p.sub(e, f.B + f.M, X)
    parity = p.bit(t, 0)
    m2 = p.select(parity, p.shl_k(p.zext(m, f.P + 1), 1), p.zext(m, f.P + 1), f.P + 1)
    half = p.sar1(p.sub(t, p.zext(parity, X), X))
    L = (f.P + 4) // 2
    width = f.P + 1 + 2 * L
    width += width % 2
    radicand = p.shl_k(p.zext(m2, width), 2 * L)
    n = width // 2
    rem, root = p.const(0, n + 2), p.const(0, n + 1)
    for index in range(n):
        rem = p.cat(p.bits(rem, 0, n), p.bits(radicand, width - 2 - 2 * index, 2))
        trial = p.cat(p.bits(root, 0, n), p.const(1, 2))  # (root << 2) | 1
        ge = p.not_(p.ult(rem, trial, n + 2))
        rem = p.select(ge, p.sub(rem, trial, n + 2), rem, n + 2)
        root = p.cat(p.bits(root, 0, n), ge)
    sticky = p.not_(p.eq(rem, 0, n + 2))
    norm, lz = normalize(p, p.zext(p.cat(root, sticky), f.R))
    exp = p.sub(p.add(half, f.B + f.R - 2 - L, X), lz, X)
    finite = round_pack(p, f, p.const(0, 1), exp, norm)
    return finish(p, f, finite, zero=A["zero"], zero_word=a,
                  inf=p.and_(A["inf"], p.not_(A["s"])), inf_sign=p.const(0, 1), nan=nan)


def fma(p: Program, f: Fmt, a: Word, b: Word, c: Word) -> Word:
    """a*b + c with a single rounding."""
    A, Bv, C = unpack(p, f, a), unpack(p, f, b), unpack(p, f, c)
    sp = p.xor(A["s"], Bv["s"])
    product_nan = p.or_(p.and_(A["inf"], Bv["zero"]), p.and_(A["zero"], Bv["inf"]))
    product_inf = p.or_(A["inf"], Bv["inf"])
    nan = p.any_(A["nan"], Bv["nan"], C["nan"], product_nan,
                 p.and_(p.and_(product_inf, C["inf"]), p.xor(sp, C["s"])))
    inf = p.or_(product_inf, C["inf"])
    inf_sign = p.select(product_inf, sp, C["s"], 1)
    product_zero = p.or_(A["zero"], Bv["zero"])
    SW = 2 * f.P
    RP = 2 * f.W
    pn, lzp = normalize(p, p.zext(p.mul_full(A["sig"], Bv["sig"]), RP))
    pm = p.bits(pn, RP - SW, SW)
    ep = p.sub(p.sub(p.add(A["exp"], Bv["exp"], X), f.B + 2 * f.M - RP + 1, X), lzp, X)
    cn, lzc = normalize(p, p.zext(C["sig"], f.W))
    cm = p.cat(p.bits(cn, f.W - f.P, f.P), p.const(0, SW - f.P))
    ec = p.sub(p.add(C["exp"], f.W - 1 - f.M, X), lzc, X)
    c_big = p.and_(p.not_(C["zero"]), p.any_(
        product_zero, p.slt(ep, ec, X), p.and_(p.eq(ep, ec, X), p.ult(pm, cm, SW))))
    s_big = p.select(c_big, C["s"], sp, 1)
    s_small = p.select(c_big, sp, C["s"], 1)
    e_big = p.select(c_big, ec, ep, X)
    e_small = p.select(c_big, ep, ec, X)
    m_big = p.select(c_big, cm, pm, SW)
    m_small = p.select(c_big, pm, cm, SW)
    R = 2 * f.R
    up = R - 3 - (SW - 1)
    big = p.shl_k(p.zext(m_big, R), up)
    small = p.shl_k(p.zext(m_small, R), up)
    diff = p.sub(e_big, e_small, X)
    diff = p.select(p.ult(R - 1, diff, X), R - 1, diff, X)
    small = sticky_shr(p, small, p.bits(diff, 0, _log2(R)))
    total = p.select(p.xor(s_big, s_small), p.sub(big, small, R), p.add(big, small, R), R)
    zero = p.eq(total, 0, R)
    norm, lz = normalize(p, total)
    finite = round_pack(p, f, s_big, p.sub(p.add(e_big, 2, X), lz, X), norm)
    return finish(p, f, finite, zero=zero, zero_word=signed_zero(p, f, p.and_(sp, C["s"])),
                  inf=inf, inf_sign=inf_sign, nan=nan)


def min_max(p: Program, f: Fmt, a: Word, b: Word, *, maximum: bool) -> Word:
    A, Bv = unpack(p, f, a), unpack(p, f, b)
    sign_mask, ones = 1 << (f.W - 1), (1 << f.W) - 1
    key_a = p.xor(a, p.select(A["s"], ones, sign_mask, f.W), f.W)
    key_b = p.xor(b, p.select(Bv["s"], ones, sign_mask, f.W), f.W)
    less = p.ult(key_a, key_b, f.W)
    result = p.select(less, b, a, f.W) if maximum else p.select(less, a, b, f.W)
    return p.select(p.or_(A["nan"], Bv["nan"]), f.QNAN, result, f.W)


def round_integral(p: Program, f: Fmt, a: Word, mode: str) -> Word:
    A = unpack(p, f, a)
    W = f.W
    magnitude = p.zext(p.bits(a, 0, W - 1), W)
    e = p.zext(A["e"], X)
    integral = p.not_(p.ult(e, f.B + f.M, X))
    below_one = p.ult(e, f.B, X)
    k = p.bits(p.sub(f.B + f.M, e, X), 0, _log2(W))
    unit = p.shl(p.const(1, W), k, W)
    mask = p.sub(unit, 1, W)
    truncated = p.and_(magnitude, p.not_(mask), W)
    fraction_nonzero = p.not_(p.eq(p.and_(magnitude, mask, W), 0, W))
    nonzero = p.not_(A["zero"])
    one = f.B << f.M
    if mode == "trunc":
        up, small = p.const(0, 1), p.const(0, W)
    elif mode == "floor":
        up = p.and_(A["s"], fraction_nonzero)
        small = p.select(p.and_(A["s"], nonzero), one, 0, W)
    elif mode == "ceil":
        up = p.and_(p.not_(A["s"]), fraction_nonzero)
        small = p.select(p.and_(p.not_(A["s"]), nonzero), one, 0, W)
    elif mode == "nearest":
        half = p.cat(p.const(0, 1), p.bits(unit, 1, W - 1))  # unit >> 1, wiring
        below_half = p.cat(p.const(0, 1), p.bits(mask, 1, W - 1))  # mask >> 1, wiring
        half_bit = p.not_(p.eq(p.and_(magnitude, half, W), 0, W))
        rest = p.not_(p.eq(p.and_(magnitude, below_half, W), 0, W))
        lsb = p.not_(p.eq(p.and_(magnitude, unit, W), 0, W))
        up = p.and_(half_bit, p.or_(rest, lsb))
        small = p.select(p.ult((f.B - 1) << f.M, magnitude, W), one, 0, W)
    else:
        raise VerificationError(f"unknown rounding mode {mode}")
    middle = p.select(up, p.add(truncated, unit, W), truncated, W)
    result = p.select(integral, magnitude, p.select(below_one, small, middle, W), W)
    return p.select(A["nan"], f.QNAN, p.cat(A["s"], p.bits(result, 0, W - 1)), W)


def convert_float(p: Program, source: Fmt, target: Fmt, a: Word) -> Word:
    """promote f32->f64 (exact) or demote f64->f32 (RNE)."""
    A = unpack(p, source, a)
    register = 64
    norm, lz = normalize(p, p.zext(A["sig"], register))
    exp = p.sub(p.add(A["exp"], target.B - source.B - source.M + register - 1 + 0, X), lz, X)
    finite = round_pack(p, target, A["s"], exp, norm)
    return finish(p, target, finite, zero=A["zero"], zero_word=signed_zero(p, target, A["s"]),
                  inf=A["inf"], inf_sign=A["s"], nan=A["nan"])


def int_to_float(p: Program, f: Fmt, x: Word, *, signed: bool) -> Word:
    N = x.width
    if signed:
        negative = p.bit(x, N - 1)
        magnitude = p.select(negative, p.sub(0, x, N), x, N)
    else:
        negative, magnitude = p.const(0, 1), x
    register = max(N, 32 if f.W == 32 else 64)
    norm, lz = normalize(p, p.shl_k(p.zext(magnitude, register), register - N))
    finite = round_pack(p, f, negative, p.sub(f.B + N - 1, lz, X), norm)
    return p.select(p.eq(magnitude, 0, N), 0, finite, f.W)


def float_to_int(p: Program, f: Fmt, a: Word, N: int, *, signed: bool, saturating: bool):
    """Truncate toward zero. Trapping form returns (trap, value); saturating returns value."""
    A = unpack(p, f, a)
    register = 64 if f.P + N < 64 else 128
    u = p.sub(A["exp"], f.B, X)
    negative_u = p.slt(u, 0, X)
    clamped = p.select(p.slt(N, u, X), N, u, X)
    clamped = p.select(negative_u, 0, clamped, X)
    shifted = p.shl(p.zext(A["sig"], register), p.bits(clamped, 0, _log2(register)), register)
    width = register - f.M
    magnitude = p.select(negative_u, 0, p.bits(shifted, f.M, width), width)
    if signed:
        limit = 1 << (N - 1)
        in_range = p.or_(p.ult(magnitude, limit, width), p.and_(A["s"], p.eq(magnitude, limit, width)))
    else:
        in_range = p.and_(p.ult(magnitude, 1 << N, width), p.or_(p.not_(A["s"]), p.eq(magnitude, 0, width)))
    ok = p.and_(p.not_(A["nan"]), in_range)
    low = p.bits(magnitude, 0, N)
    value = p.select(A["s"], p.sub(0, low, N), low, N) if signed else low
    if not saturating:
        return p.not_(ok), value
    if signed:
        bound = p.select(A["s"], 1 << (N - 1), (1 << (N - 1)) - 1, N)
    else:
        bound = p.select(A["s"], 0, (1 << N) - 1, N)
    clipped = p.select(ok, value, bound, N)
    return p.select(A["nan"], 0, clipped, N)


# -- operation registry ----------------------------------------------------------------

def _binary(name, function):
    return {"arity": 2, "run": function}


def operations() -> dict:
    ops = {}
    for f in (F32, F64):
        n = f.name
        ops[f"{n}.add"] = (f, 2, lambda p, f=f, a=None, b=None: add_sub(p, f, a, b, subtract=False))
        ops[f"{n}.sub"] = (f, 2, lambda p, f=f, a=None, b=None: add_sub(p, f, a, b, subtract=True))
        ops[f"{n}.mul"] = (f, 2, lambda p, f=f, a=None, b=None: mul(p, f, a, b))
        ops[f"{n}.div"] = (f, 2, lambda p, f=f, a=None, b=None: div(p, f, a, b))
        ops[f"{n}.sqrt"] = (f, 1, lambda p, f=f, a=None: sqrt(p, f, a))
        ops[f"{n}.fma"] = (f, 3, lambda p, f=f, a=None, b=None, c=None: fma(p, f, a, b, c))
        ops[f"{n}.min"] = (f, 2, lambda p, f=f, a=None, b=None: min_max(p, f, a, b, maximum=False))
        ops[f"{n}.max"] = (f, 2, lambda p, f=f, a=None, b=None: min_max(p, f, a, b, maximum=True))
        for mode in ("ceil", "floor", "trunc", "nearest"):
            ops[f"{n}.{mode}"] = (f, 1, lambda p, f=f, a=None, mode=mode: round_integral(p, f, a, mode))
    ops["f64.promote_f32"] = (F32, 1, lambda p, a=None: convert_float(p, F32, F64, a))
    ops["f32.demote_f64"] = (F64, 1, lambda p, a=None: convert_float(p, F64, F32, a))
    for f in (F32, F64):
        for N in (32, 64):
            for signed, tag in ((True, "s"), (False, "u")):
                ops[f"{f.name}.convert_i{N}_{tag}"] = (
                    ("int", N), 1, lambda p, f=f, signed=signed, a=None: int_to_float(p, f, a, signed=signed))
                ops[f"i{N}.trunc_{f.name}_{tag}"] = (
                    f, 1, lambda p, f=f, N=N, signed=signed, a=None: float_to_int(
                        p, f, a, N, signed=signed, saturating=False))
                ops[f"i{N}.trunc_sat_{f.name}_{tag}"] = (
                    f, 1, lambda p, f=f, N=N, signed=signed, a=None: float_to_int(
                        p, f, a, N, signed=signed, saturating=True))
    return ops


def run(name: str, *inputs: int):
    """Execute one counted program on raw input bit patterns; return (output, program)."""
    source, arity, function = operations()[name]
    width = source[1] if isinstance(source, tuple) else source.W
    if len(inputs) != arity:
        raise VerificationError(f"{name} takes {arity} inputs")
    p = Program()
    output = function(p, **{key: Word(value, width) for key, value in zip("abc", inputs)})
    if isinstance(output, tuple):
        return tuple(item._value for item in output), p
    return output._value, p


# -- exact-rational reference ------------------------------------------------------------

def decode(bits: int, f: Fmt):
    sign = bits >> (f.W - 1)
    e = (bits >> f.M) & ((1 << f.E) - 1)
    fraction = bits & ((1 << f.M) - 1)
    if e == (1 << f.E) - 1:
        return ("nan", sign) if fraction else ("inf", sign)
    if e == 0:
        value = Fraction(fraction, 1 << (f.M + f.B - 1))
    else:
        value = Fraction((1 << f.M) | fraction) * Fraction(2) ** (e - f.B - f.M)
    return ("num", sign, value)


def encode(value: Fraction, sign: int, f: Fmt, *, sticky: bool = False) -> int:
    """Round sign * value (value >= 0, exact) to f with round-to-nearest-even.

    `sticky` marks a true magnitude strictly between `value` and the next multiple of a
    far finer quantum (an inexact square root); ties then round up."""
    if value == 0:
        return sign << (f.W - 1)
    exponent = value.numerator.bit_length() - value.denominator.bit_length()
    while Fraction(2) ** exponent > value:
        exponent -= 1
    while Fraction(2) ** (exponent + 1) <= value:
        exponent += 1
    quantum = max(exponent, 1 - f.B) - f.M
    scaled = value / Fraction(2) ** quantum
    integer = scaled.numerator // scaled.denominator
    remainder = scaled - integer
    half = Fraction(1, 2)
    if remainder > half or (remainder == half and (sticky or integer & 1)):
        integer += 1
    if integer == 1 << f.P:
        integer, quantum = 1 << f.M, quantum + 1
    biased = 0 if integer < (1 << f.M) else quantum + f.M + f.B
    if biased >= (1 << f.E) - 1:
        return (sign << (f.W - 1)) | f.INF
    return (sign << (f.W - 1)) | (biased << f.M) | (integer & ((1 << f.M) - 1))


def _special(decoded, f: Fmt):
    return f.QNAN if decoded[0] == "nan" else None


def _signed(decoded):
    return -decoded[2] if decoded[1] else decoded[2]


def reference(name: str, *inputs: int):
    if name in ("f64.promote_f32", "f32.demote_f64"):
        source, target = (F32, F64) if name == "f64.promote_f32" else (F64, F32)
        d = decode(inputs[0], source)
        if d[0] == "nan":
            return target.QNAN
        if d[0] == "inf":
            return (d[1] << (target.W - 1)) | target.INF
        return encode(d[2], d[1], target)
    family, operation = name.split(".", 1)
    if family in ("i32", "i64"):
        N = int(family[1:])
        trunc, rest = operation.split("_f", 1)
        f = FORMATS[int(rest[:2])]
        signed = rest.endswith("_s")
        d = decode(inputs[0], f)
        low, high = (-(1 << (N - 1)), (1 << (N - 1)) - 1) if signed else (0, (1 << N) - 1)
        saturating = trunc == "trunc_sat"
        if d[0] == "nan":
            return 0 if saturating else (1, 0)
        if d[0] == "inf":
            value = None
        else:
            exact = _signed(d)
            value = math.trunc(exact)
            value = value if low <= value <= high else None
        if saturating:
            if value is None:
                return high if not d[1] else low % (1 << N)
            return value % (1 << N)
        return (1, 0) if value is None else (0, value % (1 << N))
    f = FORMATS[int(family[1:])]
    if operation.startswith("convert_i"):
        N = int(operation[9:11])
        x = inputs[0]
        if operation.endswith("_s") and x >> (N - 1):
            x -= 1 << N
        return encode(Fraction(abs(x)), int(x < 0), f) if x else 0
    ds = [decode(value, f) for value in inputs]
    if operation in ("add", "sub", "mul", "div", "fma"):
        if any(d[0] == "nan" for d in ds):
            return f.QNAN
        if operation == "sub":
            ds[1] = (ds[1][0], ds[1][1] ^ 1, *ds[1][2:])
        return _arith(operation, ds, f)
    if operation == "sqrt":
        d = ds[0]
        if d[0] == "nan" or (d[1] and not (d[0] == "num" and d[2] == 0)):
            return f.QNAN
        if d[0] == "inf":
            return f.INF
        if d[2] == 0:
            return inputs[0]
        return _sqrt(d[2], f)
    if operation in ("min", "max"):
        if any(d[0] == "nan" for d in ds):
            return f.QNAN
        key = [_order(d) for d in ds]
        pick_first = (key[0] <= key[1]) if operation == "min" else (key[0] >= key[1])
        return inputs[0] if pick_first else inputs[1]
    if operation in ("ceil", "floor", "trunc", "nearest"):
        d = ds[0]
        if d[0] == "nan":
            return f.QNAN
        if d[0] == "inf":
            return inputs[0]
        x = _signed(d)
        y = {"ceil": math.ceil, "floor": math.floor, "trunc": math.trunc, "nearest": round}[operation](x)
        return encode(Fraction(abs(y)), d[1], f)
    raise VerificationError(f"no reference for {name}")


def _order(d):
    if d[0] == "inf":
        return (-1 if d[1] else 1) * Fraction(10) ** 400, 0
    value = _signed(d)
    return value, (0 if d[1] else 1) if value == 0 else 0


def _arith(operation, ds, f):
    kinds = [d[0] for d in ds]
    signs = [d[1] for d in ds]
    if operation in ("add", "sub"):
        (ka, kb), (sa, sb) = kinds, signs
        if ka == "inf" and kb == "inf":
            return f.QNAN if sa != sb else (sa << (f.W - 1)) | f.INF
        if ka == "inf" or kb == "inf":
            return ((sa if ka == "inf" else sb) << (f.W - 1)) | f.INF
        total = _signed(ds[0]) + _signed(ds[1])
        if total == 0:
            return (sa & sb) << (f.W - 1)
        return encode(abs(total), int(total < 0), f)
    if operation == "mul":
        s = signs[0] ^ signs[1]
        if "inf" in kinds:
            if any(d[0] == "num" and d[2] == 0 for d in ds):
                return f.QNAN
            return (s << (f.W - 1)) | f.INF
        return encode(ds[0][2] * ds[1][2], s, f)
    if operation == "div":
        s = signs[0] ^ signs[1]
        a, b = ds
        if a[0] == "inf" and b[0] == "inf":
            return f.QNAN
        if a[0] == "inf":
            return (s << (f.W - 1)) | f.INF
        if b[0] == "inf":
            return s << (f.W - 1)
        if b[2] == 0:
            return f.QNAN if a[2] == 0 else (s << (f.W - 1)) | f.INF
        return encode(a[2] / b[2], s, f)
    if operation == "fma":
        a, b, c = ds
        sp = a[1] ^ b[1]
        if (a[0] == "inf" and b[0] == "num" and b[2] == 0) or (b[0] == "inf" and a[0] == "num" and a[2] == 0):
            return f.QNAN
        product_inf = a[0] == "inf" or b[0] == "inf"
        if product_inf and c[0] == "inf" and sp != c[1]:
            return f.QNAN
        if product_inf:
            return (sp << (f.W - 1)) | f.INF
        if c[0] == "inf":
            return (c[1] << (f.W - 1)) | f.INF
        product = a[2] * b[2] * (-1 if sp else 1)
        total = product + _signed(c)
        if total == 0:
            return (sp & c[1]) << (f.W - 1)
        return encode(abs(total), int(total < 0), f)
    raise VerificationError(operation)


def _sqrt(value: Fraction, f: Fmt) -> int:
    K = 2400
    scaled = value * Fraction(2) ** (2 * K)
    integer = scaled.numerator // scaled.denominator
    root = math.isqrt(integer)
    exact = root * root == scaled
    return encode(Fraction(root, 1 << K), 0, f, sticky=not exact)


# -- verification --------------------------------------------------------------------------

def _edge_words(f: Fmt) -> list[int]:
    sign = 1 << (f.W - 1)
    one = f.B << f.M
    base = [
        0, 1, (1 << f.M) - 1, 1 << f.M, ((1 << f.M) | 1), one, one | 1, one - 1,
        (f.B - 1) << f.M, ((f.B - 1) << f.M) | 1, (f.B + 1) << f.M, ((f.B + 1) << f.M) | (1 << (f.M - 1)),
        (f.B + f.M) << f.M, ((f.B + f.M) << f.M) - 1, ((f.B + f.M - 1) << f.M) | 1,
        f.INF - 1, f.INF, f.INF | 1, f.QNAN, f.INF | ((1 << f.M) - 1),
        ((2 * f.B) << f.M) | 0x5, 1 << (f.M - 1), (1 << (f.M - 1)) | 1,
    ]
    for N in (31, 32, 63, 64):
        exponent = f.B + N
        if exponent < (1 << f.E) - 1:
            base += [exponent << f.M, (exponent << f.M) - 1, (exponent << f.M) + 1, ((exponent - 1) << f.M) | ((1 << f.M) - 1)]
    for k in (0.5, 1.5, 2.5, 3.5, -0.5, 4.5, 1e-40, 3.4e38, 1e300, 2.0 ** -1074):
        try:
            base.append(int.from_bytes(struct.pack(">f" if f.W == 32 else ">d", k), "big"))
        except OverflowError:
            pass  # not representable in this format
    return sorted({word & ((1 << f.W) - 1) for word in base} | {(word | sign) & ((1 << f.W) - 1) for word in base})


def _interesting(rng: random.Random, f: Fmt) -> int:
    choice = rng.randrange(6)
    if choice == 0:
        return rng.getrandbits(f.W)
    if choice == 1:  # near the exponent extremes
        exponent = rng.choice([0, 1, 2, (1 << f.E) - 2, (1 << f.E) - 3, f.B, f.B - 1, f.B + f.M])
    elif choice == 2:
        exponent = rng.randrange(f.B - 2 * f.M, f.B + 2 * f.M)
    else:
        exponent = rng.randrange(0, (1 << f.E) - 1)
    fraction = rng.choice([rng.getrandbits(f.M), 0, (1 << f.M) - 1, 1 << rng.randrange(f.M), rng.getrandbits(3)])
    return (rng.getrandbits(1) << (f.W - 1)) | (exponent << f.M) | fraction


def _related(rng, f, a):
    """A second operand chosen to provoke cancellation, ties and alignment edges."""
    choice = rng.randrange(4)
    if choice == 0:
        return a ^ (1 << (f.W - 1))
    if choice == 1:
        return (a ^ (1 << (f.W - 1))) + rng.choice([-1, 1, 2]) & ((1 << f.W) - 1)
    if choice == 2:
        return (a + (rng.randrange(-3, 4) << f.M)) & ((1 << f.W) - 1)
    return _interesting(rng, f)


def vectors(name: str, count: int, rng: random.Random) -> list[tuple[int, ...]]:
    source, arity, _ = operations()[name]
    if isinstance(source, tuple):
        N = source[1]
        edges = [0, 1, (1 << N) - 1, 1 << (N - 1), (1 << (N - 1)) - 1, (1 << (N - 1)) + 1,
                 (1 << 24) + 1, (1 << 53) + 1, (1 << 24) - 1, 3 << 22, (1 << 25) + 3]
        edges = [value & ((1 << N) - 1) for value in edges]
        randoms = [rng.getrandbits(N) >> rng.randrange(N) for _ in range(count)]
        return [(value,) for value in edges + randoms]
    f = source
    edges = _edge_words(f)
    sign = 1 << (f.W - 1)
    specials = sorted({value | s for value in (0, 1, (1 << f.M) - 1, 1 << f.M, f.B << f.M, f.INF - 1, f.INF,
                                                f.QNAN, f.INF | 1) for s in (0, sign)})
    rows = []
    if arity == 1:
        rows = [(word,) for word in edges] + [(_interesting(rng, f),) for _ in range(count)]
    elif arity == 2:
        rows = [(x, y) for x in edges for y in edges[:: max(1, len(edges) // 16)]]
        rows += [(x, y) for x in specials for y in specials]  # every special pair, both signs
        for _ in range(count):
            a = _interesting(rng, f)
            rows.append((a, _related(rng, f, a)))
    else:
        rows = [(x, y, z) for x in edges[::4] for y in edges[::5] for z in edges[::6]]
        rows += [(x, y, z) for x in specials for y in specials for z in specials]
        for _ in range(count):
            a, b = _interesting(rng, f), _interesting(rng, f)
            if rng.randrange(2):
                exact = reference(f"{f.name}.mul", a, b)
                c = exact ^ (1 << (f.W - 1)) if exact != f.QNAN else _interesting(rng, f)
                c = (c + rng.randrange(-2, 3)) & ((1 << f.W) - 1)
            else:
                c = _interesting(rng, f)
            rows.append((a, b, c))
    return rows


def _hardware_cross_check(name: str, inputs: tuple[int, ...], expected) -> None:
    """Independent check of the rational reference against host IEEE arithmetic."""
    try:
        import numpy as np
    except ImportError:  # numpy is an optional cross-check, never the oracle
        np = None
    family, operation = name.split(".", 1)
    if family not in ("f32", "f64") or operation not in ("add", "sub", "mul", "div", "sqrt", "fma"):
        return
    width = int(family[1:])
    if width == 32 and np is None:
        return
    if width == 32 and operation == "fma":
        return
    values = [struct.unpack(">f" if width == 32 else ">d", v.to_bytes(width // 8, "big"))[0] for v in inputs]
    if width == 64:
        try:
            result = {"add": lambda a, b: a + b, "sub": lambda a, b: a - b, "mul": lambda a, b: a * b,
                      "div": lambda a, b: a / b, "sqrt": math.sqrt, "fma": math.fma}[operation](*values)
        except (ZeroDivisionError, ValueError, OverflowError):
            return
        bits = int.from_bytes(struct.pack(">d", result), "big")
    else:
        with np.errstate(all="ignore"):
            a = [np.float32(v) for v in values]
            result = {"add": lambda x, y: x + y, "sub": lambda x, y: x - y, "mul": lambda x, y: x * y,
                      "div": lambda x, y: x / y, "sqrt": np.sqrt}[operation](*a)
        bits = int(np.array([result], dtype=np.float32).view(np.uint32)[0])
    f = FORMATS[width]
    is_nan = (bits & f.INF) == f.INF and bits & ((1 << f.M) - 1)
    if is_nan:
        if expected != f.QNAN:
            raise VerificationError(f"rational reference disagrees with host NaN for {name}")
    elif bits != expected:
        raise VerificationError(f"rational reference disagrees with host IEEE for {name} {inputs}")


def verify_operation(name: str, count: int, seed: int = SEED) -> dict:
    rng = random.Random(f"{seed}:{name}")
    trace = None
    cap = None
    rows = vectors(name, count, rng)
    for inputs in rows:
        output, program = run(name, *inputs)
        expected = reference(name, *inputs)
        if isinstance(expected, tuple) and expected[0] == 1:
            output = (output[0], 0)  # the value of a trapping conversion is undefined
        if output != expected:
            raise VerificationError(f"{name} mismatch on {[hex(v) for v in inputs]}: {output!r} != {expected!r}")
        _hardware_cross_check(name, inputs, expected)
        if trace is None:
            trace, cap = program.trace, program.count
        elif program.trace != trace or program.count != cap:
            raise VerificationError(f"{name} charged trace is path-dependent")
    return {"cap": cap, "vectors": len(rows), "primitive_invocations": len(trace)}


def policy() -> dict:
    """Published caps: each the counted total of its single path-independent program."""
    operations_caps = {}
    for name, (source, arity, _) in sorted(operations().items()):
        width = source[1] if isinstance(source, tuple) else source.W
        _, program = run(name, *([0] * arity))
        summary = {}
        for operation, op_width, unit in program.trace:
            key = f"{operation}[{op_width}]"
            row = summary.setdefault(key, {"invocations": 0, "unit_cap": unit})
            row["invocations"] += 1
        operations_caps[name] = {
            "cap": program.count,
            "primitive_invocations": len(program.trace),
            "primitives": dict(sorted(summary.items())),
            "path_independent": True,
        }
    comparisons = v6_float.policy()["formats"]
    return {
        "method": "counted branch-free primitive programs over integer_caps_by_width and full_product",
        "rounding": "round-to-nearest-even; subnormal inputs and outputs; signed zeros; infinities",
        "nan_rule": "every NaN result is the positive canonical NaN (valid Wasm canonical NaN)",
        "traps": "i32/i64.trunc_* return (trap, value); value is defined only when trap is 0",
        "saturating": "i32/i64.trunc_sat_* map NaN to 0 and clamp out-of-range values",
        "operations": operations_caps,
        "v6_comparison_and_simple_caps": comparisons,
        "uncapped_operations": [],
        "uncapped_rule": "operations not listed have no cap and need an exhibited body",
    }


def verify(count: int = 64) -> dict:
    v6_float.verify()
    return {name: verify_operation(name, count) for name in sorted(operations())}


if __name__ == "__main__":
    import argparse
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors", type=int, default=64, help="random vectors per operation")
    parser.add_argument("--only")
    args = parser.parse_args()
    names = [args.only] if args.only else sorted(operations())
    for item in names:
        print(json.dumps({item: verify_operation(item, args.vectors)}), flush=True)
