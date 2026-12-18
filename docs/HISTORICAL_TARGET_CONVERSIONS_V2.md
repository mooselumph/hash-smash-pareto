# Historical target conversions v2

This additive score-only v5 registry covers production Pareto SHA-256 r39–r64,
SHA3-256 r7–r24, and BLAKE3 r3 without changing the frozen
`collision-gates-v2` model, either v1 historical registry, or any prior capsule
or dry-run artifact.

## Authentication

Production used source revisions `599dd143fa7432605cbc43fb8f5044d029775099`
(tree `74c87346c8c1e11bb0b164ae3b865b0a836de342`) and
`4ae50b1f4dcc5e0504430e5ba47077b4657575e8`
(tree `24628e05887a67beca31511aed52d0919acbc4c5`). The only diff between
these revisions is `experiments/runner.py` and `tests/test_experiments.py`.
Their `collision-frontier-v5`, trusted operation counter, SHA-256, Keccak, and
BLAKE3 reference bytes are identical. Therefore every target has the same C
under both production evaluator revisions.

SHA-256 C is reproduced by parameterizing the trusted historical compressor
counter. SHA3 C is reproduced on one arbitrary-state Keccak-f[1600] prefix
permutation, the exact `collision-frontier-v5` sponge-permutation accounting
unit; the counter costs 271 word operations per round. BLAKE3 r3 reproduces
C=638.

The numerator generator uses the frozen AND/XOR circuit implementation.
SHA-256 has an arbitrary 256-bit incoming state plus arbitrary 512-bit block.
SHA3 has an arbitrary 1600-bit state and retains all 1600 output bits, so no
sponge-state or squeeze specialization is allowed. Each SHA3 round is exactly
6,400 gates: 3,200 for theta/rho/pi and 3,200 for chi; iota is a constant XOR.
Four deterministic random vectors per target match the independent organizer
SHA-256 compressor or Keccak permutation. The existing BLAKE3 r3 binding
reproduces N=24,004.

Run:

```text
python3 scripts/reference_historical_target_gate_costs_v2.py --check
python3 -m unittest tests.test_historical_target_conversions_v2
```

## Constants

K is 6,375 for every row. The final column is
`log2(max(N, K*C)/D)`.

| Target | C | N | D | Additive timeLog2 |
| --- | ---: | ---: | ---: | ---: |
| sha256-r39 | 2812 | 67133 | 59073 | 8.245379245612657 |
| sha256-r40 | 2896 | 69058 | 60998 | 8.241581193744016 |
| sha256-r41 | 2980 | 70987 | 62927 | 8.237914697344927 |
| sha256-r42 | 3064 | 72913 | 64853 | 8.234524516135572 |
| sha256-r43 | 3148 | 74831 | 66771 | 8.231495425587662 |
| sha256-r44 | 3232 | 76759 | 68699 | 8.228419630873207 |
| sha256-r45 | 3316 | 78685 | 70625 | 8.225546576164696 |
| sha256-r46 | 3400 | 80606 | 72546 | 8.222920208121156 |
| sha256-r47 | 3484 | 82533 | 74473 | 8.220308680797659 |
| sha256-r48 | 3568 | 84448 | 76388 | 8.218051127856516 |
| sha256-r49 | 3652 | 86371 | 78311 | 8.215753326323073 |
| sha256-r50 | 3736 | 88292 | 80232 | 8.213598226004684 |
| sha256-r51 | 3820 | 90216 | 82156 | 8.211488228378458 |
| sha256-r52 | 3904 | 92145 | 84085 | 8.209386124900563 |
| sha256-r53 | 3988 | 94072 | 86012 | 8.207408989426137 |
| sha256-r54 | 4072 | 95998 | 87938 | 8.205532371877101 |
| sha256-r55 | 4156 | 97929 | 89869 | 8.203653637089522 |
| sha256-r56 | 4240 | 99861 | 91801 | 8.201835927348954 |
| sha256-r57 | 4324 | 101789 | 93729 | 8.200152564211800 |
| sha256-r58 | 4408 | 103720 | 95660 | 8.198489964331072 |
| sha256-r59 | 4492 | 105639 | 97579 | 8.197068761037697 |
| sha256-r60 | 4576 | 107555 | 99495 | 8.195744557266071 |
| sha256-r61 | 4660 | 109487 | 101427 | 8.194241640965155 |
| sha256-r62 | 4744 | 111414 | 103354 | 8.192863221806295 |
| sha256-r63 | 4828 | 113349 | 105289 | 8.191424393344159 |
| sha256-r64 | 4912 | 115276 | 107216 | 8.190143780220849 |
| sha3-256-r7 | 1897 | 44800 | 38080 | 8.310967731849752 |
| sha3-256-r8 | 2168 | 51200 | 44480 | 8.279489500376584 |
| sha3-256-r9 | 2439 | 57600 | 50880 | 8.255472619258049 |
| sha3-256-r10 | 2710 | 64000 | 57280 | 8.236542890723198 |
| sha3-256-r11 | 2981 | 70400 | 63680 | 8.221237571193740 |
| sha3-256-r12 | 3252 | 76800 | 70080 | 8.208606014220075 |
| sha3-256-r13 | 3523 | 83200 | 76480 | 8.198003483260436 |
| sha3-256-r14 | 3794 | 89600 | 82880 | 8.188977207471142 |
| sha3-256-r15 | 4065 | 96000 | 89280 | 8.181199856879422 |
| sha3-256-r16 | 4336 | 102400 | 95680 | 8.174428898901986 |
| sha3-256-r17 | 4607 | 108800 | 102080 | 8.168480800585561 |
| sha3-256-r18 | 4878 | 115200 | 108480 | 8.163214111406059 |
| sha3-256-r19 | 5149 | 121600 | 114880 | 8.158518052720625 |
| sha3-256-r20 | 5420 | 128000 | 121280 | 8.154304629816362 |
| sha3-256-r21 | 5691 | 134400 | 127680 | 8.150503059656506 |
| sha3-256-r22 | 5962 | 140800 | 134080 | 8.147055758038038 |
| sha3-256-r23 | 6233 | 147200 | 140480 | 8.143915399621747 |
| sha3-256-r24 | 6504 | 153600 | 146880 | 8.141042730407440 |
| blake3-r3 | 638 | 24004 | 20308 | 7.645861695668829 |

The circuit counts are reproducible organizer upper bounds under the named
basis, not minimal-circuit claims. The authentication proves the production
normalizer implementation and target-unit semantics; it does not recover
expired per-submission workflow artifacts.
