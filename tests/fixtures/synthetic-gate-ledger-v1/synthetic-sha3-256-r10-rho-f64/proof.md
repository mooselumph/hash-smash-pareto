# ORGANIZER SYNTHETIC TEST MATERIAL. Not a submission: never scored, never published to the board.

This document is organizer-authored synthetic test material for the gate-ledger accounting dry run. It is not a historical submission. It is not competitive; it exists to be completely accountable.

## 1. Target and iterated function

Target: `sha3-256-r10-prefix-v1`, the complete SHA3-256 hash restricted to 10 rounds, with the standard IV, padding and output.
For a 256-bit word x, the message M(x) is the 32 bytes of x, little-endian (32 bytes). F(x) is the complete SHA3-256-r10 digest of M(x), read as a 256-bit word.
A 32-byte message fits in one 136-byte rate block (the message, the suffix 0x06, zeros and the final 0x80), so the complete hash is one reduced-round Keccak-f[1600] permutation of the zero state XOR that block, truncated to 256 bits.
So one evaluation of F is exactly one target compression (one Keccak-f[1600] permutation of the selected round count on a 1600-bit state); the IV, padding, length, flags and the message encoding are fixed constants and wiring.
M is injective, so F(a) = F(b) with a != b gives distinct messages M(a), M(b) with equal complete digests: an ordinary collision of the target.

## 2. Machine and instruction prices

The program runs on a machine with 256-bit registers. These are the only instructions it executes. It has no memory access, no input or output, and no library or function call.

| Instruction | Semantics | Gate-ledger cap |
| --- | --- | --- |
| `LDI r, imm` | load an immediate | `load-immediate256` = 0 |
| `MOV r, s` | copy a register | `move256` = 0 |
| `F r, s` | r = F(s) (Section 1) | one target compression, N = 64000 gates |
| `ADD r, s, 1` | r = s + 1 mod 2^256 | `add-mod-2^256` = 1274 |
| `EQ q, r, s` | q = 1 if r = s else 0 | `equal256` = 511 |
| `LTU q, r, s` | q = 1 if r < s (unsigned) else 0 | `unsigned-order256` = 1021 |
| `BNZ q, label` | jump to label if q != 0 | `conditional-branch256` = 1532 |
| `HALT` | stop; the result stays in registers | priced as `conditional-branch256` = 1532 |
| `FSQRT r, s` | r = f64.sqrt(s) on the low 64 bits | `floating_point_caps` `f64.sqrt` = 50732 |
| `FMUL r, s, t` | r = f64.mul(s, t) on the low 64 bits | `floating_point_caps` `f64.mul` = 28229 |
| `FTRUNC r, s` | r = i64.trunc_sat_f64_u(s), zero-extended | `floating_point_caps` `i64.trunc_sat_f64_u` = 4415 |
| `SHLI r, s, k` | r = s << k for a fixed k | `fixed-shift256` = 0 |

## 3. Program

```text
P0  LDI F0, 0x4002000000000000        ; f64 2.25
P1  LDI F1, 0x43E0000000000000        ; f64 2^63
P2  FSQRT F2, F0             ; exactly 1.5
P3  FMUL F3, F2, F1          ; exactly 1.5 * 2^63
P4  FTRUNC HI, F3            ; HI = 0xC000000000000000, exact
P5  SHLI LIMIT, HI, 65       ; LIMIT = 3 * 2^127
00  LDI X0, 0                 ; start point
02  MOV T, X0
03  MOV H, X0
04  LDI C, 0
05  L1: F T, T               ; tortoise: one step
06      F H, H               ; hare: two steps
07      F H, H
08      ADD C, C, 1
09      EQ Q, T, H
10      BNZ Q, MEET
11      LTU G, C, LIMIT
12      BNZ G, L1
13      HALT                 ; fail: no meeting within LIMIT iterations
14  MEET: MOV A, X0
15      LDI C, 0
16      EQ Q, A, T
17      BNZ Q, FAIL0         ; X0 lies on its own cycle (mu = 0)
18  L3: F FA, A
19      F FB, T
20      EQ Q, FA, FB
21      BNZ Q, FOUND
22      MOV A, FA
23      MOV T, FB
24      ADD C, C, 1
25      LTU G, C, LIMIT
26      BNZ G, L3
27      HALT                 ; fail: locate phase exceeded LIMIT
28  FAIL0: HALT
29  FOUND: HALT              ; A != T and F(A) = F(T)
```

At FOUND, A != T: the check at 16-17 makes A != T on entry to L3, and each L3 iteration continues only when FA != FB, which become the next A and T. F(A) = F(T) holds by line 20.
The preprocessing P0-P5 is exact: sqrt(2.25) = 1.5, 1.5 * 2^63 is representable, and its truncation is 0xC000000000000000 < 2^64, so LIMIT = 0xC000000000000000 * 2^65 = 3 * 2^127 on every run.

## 4. Counts (program-enforced maxima)

C counts loop iterations from 0, and each loop continues only while C < LIMIT after its increment. So L1 (lines 05-12) runs at most LIMIT times and L3 (lines 18-26) at most LIMIT times; every other line runs at most once.
LIMIT = 3 * 2^127 = 510423550381407695195061911147652317184.

| Item | Lines | Maximum executions |
| --- | --- | --- |
| F | 05, 06, 07 (3 per L1 iteration); 18, 19 (2 per L3 iteration) | 5 * LIMIT |
| ADD | 08, 24 | 2 * LIMIT |
| EQ | 09, 20 (each LIMIT); 16 (once) | 2 * LIMIT + 1 |
| LTU | 11, 25 | 2 * LIMIT |
| BNZ | 10, 12, 21, 26 (each LIMIT); 17 (once) | 4 * LIMIT + 1 |
| HALT | 13, 27, 28 or 29 (exactly one per run) | 1 |
| MOV | 02, 03, 14 (once each); 22, 23 (each LIMIT) | 2 * LIMIT + 3 |
| LDI | P0, P1, 00, 04 (once each, every run); 15 (at most once, only on the MEET path) | at most 5 |
| FSQRT, FMUL, FTRUNC, SHLI | P2, P3, P4, P5 (once each, preprocessing) | 1 each |

Every executed instruction is in this table. Preprocessing (P0-P5) runs once before line 00.

## 5. Success probability

Heuristic (declared): F behaves as a uniformly random function on 256-bit words.
Let r be the index of the first repeat in x_0 = 0, x_{i+1} = F(x_i), with r = mu + lambda. Floyd's L1 meets at an iteration at most r, and L3 needs mu <= r iterations.
So the attack reaches FOUND whenever r <= LIMIT and mu >= 1. For a random function, P[r > LIMIT] <= exp(-LIMIT (LIMIT - 1) / 2^257) < exp(-1.12) < 0.33, and P[mu = 0] <= LIMIT / 2^256 < 2^-127.
The success probability is therefore at least 0.67; the claim uses 0.6.

## 6. Memory

At most 16 registers of 32 bytes (512 bytes) and at most 36 instructions of at most 40 bytes each (opcode, three register fields and a 256-bit immediate: 1,440 bytes), so 1,952 bytes < 2^11 in total. memory_log2_bytes = 11.
