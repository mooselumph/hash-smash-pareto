#!/usr/bin/env python3
"""Gate caps for complete standard hash compressions/permutations called as library work.

Each cap is the live AND/XOR gate count of an exhibited circuit with every input
variable (no constant specialization), checked against the organizer reference
implementation on random vectors:

- SHA-256: one full 64-round compression, arbitrary 256-bit chaining state and
  512-bit block, with feed-forward (the verified numerator generator at r64);
- Keccak-f[1600]: one full 24-round permutation on an arbitrary 1600-bit state;
- BLAKE3: one full 7-round compression with arbitrary chaining value, block,
  64-bit counter, block length and flags, returning all 16 output words.
"""

from __future__ import annotations

from pathlib import Path
import random
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.reference_gate_costs import BLAKE3_IV, PERMUTATION, Circuit  # noqa: E402
from scripts import reference_historical_target_gate_costs as sha_v1  # noqa: E402
from scripts import reference_historical_target_gate_costs_v2 as numerators  # noqa: E402
from verifier import blake3, hash_functions, keccak  # noqa: E402
from verifier.errors import VerificationError  # noqa: E402

SEED = 20261130
VECTORS = 16


def blake3_compression_circuit() -> tuple[Circuit, list[list[int]]]:
    circuit = Circuit()
    cv = [circuit.word(32) for _ in range(8)]
    message = [circuit.word(32) for _ in range(16)]
    counter_low, counter_high, block_len, flags = (circuit.word(32) for _ in range(4))
    state = cv + [circuit.word(32, constant=value) for value in BLAKE3_IV[:4]]
    state += [counter_low, counter_high, block_len, flags]

    def g(a, b, c, d, x, y):
        state[a] = circuit.plus(state[a], state[b], x)
        state[d] = circuit.ror(circuit.wxor(state[d], state[a]), 16)
        state[c] = circuit.plus(state[c], state[d])
        state[b] = circuit.ror(circuit.wxor(state[b], state[c]), 12)
        state[a] = circuit.plus(state[a], state[b], y)
        state[d] = circuit.ror(circuit.wxor(state[d], state[a]), 8)
        state[c] = circuit.plus(state[c], state[d])
        state[b] = circuit.ror(circuit.wxor(state[b], state[c]), 7)

    for _ in range(7):
        g(0, 4, 8, 12, message[0], message[1])
        g(1, 5, 9, 13, message[2], message[3])
        g(2, 6, 10, 14, message[4], message[5])
        g(3, 7, 11, 15, message[6], message[7])
        g(0, 5, 10, 15, message[8], message[9])
        g(1, 6, 11, 12, message[10], message[11])
        g(2, 7, 8, 13, message[12], message[13])
        g(3, 4, 9, 14, message[14], message[15])
        message = [message[index] for index in PERMUTATION]
    outputs = [circuit.wxor(state[index], state[index + 8]) for index in range(8)]
    outputs += [circuit.wxor(state[index + 8], cv[index]) for index in range(8)]
    return circuit, outputs


def verify_blake3() -> None:
    circuit, outputs = blake3_compression_circuit()
    rng = random.Random(SEED)
    for _ in range(VECTORS):
        cv = [rng.getrandbits(32) for _ in range(8)]
        words = [rng.getrandbits(32) for _ in range(16)]
        counter, block_len, flags = rng.getrandbits(64), rng.getrandbits(32), rng.getrandbits(32)
        inputs = cv + words + [counter & 0xFFFFFFFF, counter >> 32, block_len, flags]
        actual = circuit.evaluate_words(outputs, inputs, 32)
        if tuple(actual) != blake3._compress(cv, words, counter, block_len, flags, 7):
            raise VerificationError("BLAKE3 compression circuit vector mismatch")


def verify_sha256() -> None:
    circuit, outputs = sha_v1.sha256_arbitrary_compression_circuit(64)
    rng = random.Random(SEED + 1)
    for _ in range(VECTORS):
        state = tuple(rng.getrandbits(32) for _ in range(8))
        words = [rng.getrandbits(32) for _ in range(16)]
        actual = circuit.evaluate_words(outputs, list(state) + words, 32)
        if tuple(actual) != hash_functions._compress("sha256", state, struct.pack(">16I", *words), 64):
            raise VerificationError("SHA-256 compression circuit vector mismatch")


def verify_keccak() -> None:
    circuit, outputs = numerators.sha3_arbitrary_permutation_circuit(24)
    rng = random.Random(SEED + 2)
    for _ in range(VECTORS):
        lanes = [rng.getrandbits(64) for _ in range(25)]
        actual = circuit.evaluate_words(outputs, lanes, 64)
        state = b"".join(lane.to_bytes(8, "little") for lane in lanes)
        expected = keccak.permutation(state, width_bits=1600, rounds=24)
        if actual != [int.from_bytes(expected[i:i + 8], "little") for i in range(0, 200, 8)]:
            raise VerificationError("Keccak-f[1600] permutation circuit vector mismatch")


def caps() -> dict:
    sha_circuit, sha_outputs = sha_v1.sha256_arbitrary_compression_circuit(64)
    keccak_circuit, keccak_outputs = numerators.sha3_arbitrary_permutation_circuit(24)
    blake_circuit, blake_outputs = blake3_compression_circuit()
    return {
        "sha256-compression": {
            "cap": sha_circuit.live_gate_count(sha_outputs),
            "unit": "one 64-round SHA-256 compression, arbitrary 256-bit state and 512-bit block, with feed-forward",
            "library_rule": "SHA-256 (and SHA-224) of an n-byte message costs ceil((n + 9) / 64) compressions",
        },
        "keccak-f1600-permutation": {
            "cap": keccak_circuit.live_gate_count(keccak_outputs),
            "unit": "one 24-round Keccak-f[1600] permutation on an arbitrary 1600-bit state",
            "library_rule": (
                "A Keccak-f[1600] sponge with rate r bytes costs floor(n / r) + 1 absorbing permutations "
                "for an n-byte message plus ceil(out / r) - 1 squeezing permutations for out output "
                "bytes; SHA3-256 has r = 136"),
        },
        "blake3-compression": {
            "cap": blake_circuit.live_gate_count(blake_outputs),
            "unit": "one 7-round BLAKE3 compression, arbitrary chaining value, block, counter, length and flags, all 16 output words",
            "library_rule": (
                "BLAKE3 of an n-byte message costs max(1, ceil(n / 64)) chunk-block compressions plus "
                "max(1, ceil(n / 1024)) - 1 parent compressions; extended output adds one compression "
                "per further 64 output bytes"),
        },
    }


def verify() -> dict:
    verify_sha256()
    verify_keccak()
    verify_blake3()
    result = caps()
    if result["sha256-compression"]["cap"] != sha_v1.numerator_gate_count(64):
        raise VerificationError("SHA-256 cap differs from the verified numerator generator")
    if result["keccak-f1600-permutation"]["cap"] != numerators.sha3_numerator_gate_count(24):
        raise VerificationError("Keccak cap differs from the verified numerator generator")
    return result


if __name__ == "__main__":
    import json
    print(json.dumps(verify(), indent=2))
