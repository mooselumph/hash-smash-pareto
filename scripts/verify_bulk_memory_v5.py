#!/usr/bin/env python3
"""Verify the exhibited 256-bit word bulk-memory lowering."""

from __future__ import annotations

import random
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from verifier.errors import VerificationError

WORD_BYTES = 32
SEED = 20261123


def _read_word(memory: bytearray, index: int) -> int:
    start = index * WORD_BYTES
    chunk = memory[start:start + WORD_BYTES]
    return int.from_bytes(chunk + bytes(WORD_BYTES - len(chunk)), "little")


def _write_word(memory: bytearray, index: int, word: int) -> None:
    start = index * WORD_BYTES
    length = min(WORD_BYTES, len(memory) - start)
    memory[start:start + length] = word.to_bytes(WORD_BYTES, "little")[:length]


def _source_chunk(memory: bytearray, source: int, length: int) -> int:
    index, offset = divmod(source, WORD_BYTES)
    low = _read_word(memory, index)
    high = _read_word(memory, index + 1) if offset + length > WORD_BYTES else 0
    funnel = (low | (high << (8 * WORD_BYTES))) >> (8 * offset)
    return funnel & ((1 << (8 * length)) - 1)


def fill(memory: bytearray, destination: int, byte: int, length: int) -> None:
    if min(destination, length) < 0 or destination + length > len(memory):
        raise IndexError("out of bounds")
    if not length:
        return
    broadcast = int.from_bytes(bytes([byte & 0xFF]) * WORD_BYTES, "little")
    first = destination // WORD_BYTES
    last = (destination + length - 1) // WORD_BYTES
    for index in range(first, last + 1):
        word_start = index * WORD_BYTES
        left = max(destination, word_start)
        right = min(destination + length, word_start + WORD_BYTES)
        if left == word_start and right == word_start + WORD_BYTES:
            _write_word(memory, index, broadcast)
            continue
        shift = 8 * (left - word_start)
        width = 8 * (right - left)
        mask = ((1 << width) - 1) << shift
        merged = (_read_word(memory, index) & ~mask) | (broadcast & mask)
        _write_word(memory, index, merged)


def copy(memory: bytearray, destination: int, source: int, length: int) -> None:
    if min(destination, source, length) < 0:
        raise IndexError("out of bounds")
    if source + length > len(memory) or destination + length > len(memory):
        raise IndexError("out of bounds")
    if not length or destination == source:
        return
    first = destination // WORD_BYTES
    last = (destination + length - 1) // WORD_BYTES
    indices = range(last, first - 1, -1) if destination > source else range(first, last + 1)
    for index in indices:
        word_start = index * WORD_BYTES
        left = max(destination, word_start)
        right = min(destination + length, word_start + WORD_BYTES)
        width = right - left
        source_start = source + (left - destination)
        payload = _source_chunk(memory, source_start, width)
        shift = 8 * (left - word_start)
        mask = ((1 << (8 * width)) - 1) << shift
        prior = _read_word(memory, index) if width != WORD_BYTES else 0
        _write_word(memory, index, (prior & ~mask) | (payload << shift))


def verify() -> None:
    rng = random.Random(SEED)
    cases = [
        (0, 0, 0), (1, 2, 1), (2, 1, 1), (3, 37, 65),
        (37, 3, 65), (31, 32, 97), (32, 31, 97), (63, 64, 64),
        (64, 63, 64), (100, 100, 80),
    ]
    cases += [
        (rng.randrange(0, 193), rng.randrange(0, 193), rng.randrange(0, 64))
        for _ in range(256)
    ]
    for destination, source, length in cases:
        size = 256
        length = min(length, size - destination, size - source)
        original = bytearray(rng.getrandbits(8) for _ in range(size))
        expected = original[:]
        expected[destination:destination + length] = bytes(expected[source:source + length])
        actual = original[:]
        copy(actual, destination, source, length)
        if actual != expected:
            raise VerificationError("word-granular memory.copy mismatch")
        byte = rng.randrange(256)
        expected = original[:]
        expected[destination:destination + length] = bytes([byte]) * length
        actual = original[:]
        fill(actual, destination, byte, length)
        if actual != expected:
            raise VerificationError("word-granular memory.fill mismatch")
    for operation, arguments in (
        (copy, (250, 0, 7)), (copy, (0, 250, 7)),
        (fill, (250, 0xA5, 7)),
    ):
        memory = bytearray(range(256))
        before = memory[:]
        try:
            operation(memory, *arguments)
        except IndexError:
            pass
        else:
            raise VerificationError("bulk-memory out-of-bounds did not trap")
        if memory != before:
            raise VerificationError("bulk-memory trap was not atomic")


if __name__ == "__main__":
    verify()
