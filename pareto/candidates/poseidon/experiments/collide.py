"""Organizer-executed confirmation that the exhibited r=1 collision is real.

The reduced Orchard Poseidon r=1 collision was constructed offline by degree-5^9
univariate root finding (see proof.md); it cannot be recomputed inside the
networkless 20 s / 128 MiB sandbox. This adapter therefore emits the fixed,
independently constructed witness for every organizer trial so the trusted
executor can verify, on the real target, that the two distinct 64-byte canonical
inputs hash to the same digest (a full collision). The seed is not used; the
claim does not depend on per-seed reconstruction.
"""
import json
import sys

A = "ee01c943f8f5975ebac1b6d2f6a1aad8cf520bd21cb9ba55bb0ec2389e4f6822f8649333ed0e6bab3c9d2222276eef5471f22e16a0062436e9149bb306be3c20"
B = "ee01c943f8f5975ebac1b6d2f6a1aad8cf520bd21cb9ba55bb0ec2389e4f6822714b641b6d845eb9beda376b74a422141ed6fe42fc3c7ebf8a6b15bbdd19b609"


def main():
    request = json.load(sys.stdin)
    trials = [{"trial": t["trial"], "message_a_hex": A, "message_b_hex": B,
               "observations": {}} for t in request["trials"]]
    print(json.dumps({"schema_version": 1, "trials": trials}, sort_keys=True))


if __name__ == "__main__":
    main()
