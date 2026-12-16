#!/usr/bin/env python3
"""mlkem-implicit-rejection-test.py -- verify your ML-KEM wrapper is not
reintroducing the chosen-ciphertext oracle.

FIPS 203 behavior contract: decapsulation of a malformed/corrupted ciphertext
must return a pseudorandom shared secret (implicit rejection) in constant
time -- NOT raise an error and NOT take a secret-dependent code path.

This test exercises the contract through liboqs (pip install oqs):
  1. clean encaps/decaps round-trip
  2. corrupted-ciphertext decaps == pseudorandom secret, no exception
  3. timing flatness across corrupted inputs (coarse; lab-grade only)

Anything that raises, or whose corrupted-input secret repeats the clean
secret, fails the contract. Wire it into CI against the wrapper you actually
ship, not the reference.
"""
import os
import sys
import time
import statistics

try:
    import oqs
except ImportError:
    sys.exit("pip install oqs  (liboqs-python; see https://github.com/open-quantum-safe/liboqs-python)")

KEM = "ML-KEM-768"
ROUNDS = 50


def main():
    failures = []
    with oqs.KeyEncapsulation(KEM) as server, oqs.KeyEncapsulation(KEM) as client:
        pk = server.generate_keypair()

        # 1. clean round trip
        ct, ss_client = client.encap_secret(pk)
        ss_server = server.decap_secret(ct)
        if ss_client != ss_server:
            failures.append("clean round-trip mismatch")
        print(f"clean round-trip: OK ({len(ct)} B ciphertext, {len(ss_client)} B shared secret)")

        # 2. corrupted ciphertexts: must not raise, must not match the clean secret
        bad = bytearray(ct)
        bad[0] ^= 0xFF
        try:
            ss_bad = server.decap_secret(bytes(bad))
            if ss_bad == ss_client:
                failures.append("corrupted ct returned the REAL shared secret (oracle!)")
            elif ss_bad == bytes(len(ss_client)):
                failures.append("corrupted ct returned all-zeros (worse than useless)")
            else:
                print("corrupted ct: pseudorandom secret, no exception (implicit rejection OK)")
        except Exception as e:
            failures.append(f"corrupted ct raised {type(e).__name__}: {e} (error-path oracle)")

        # 3. coarse timing flatness (lab indicator, not a side-channel audit)
        t_clean, t_bad = [], []
        for _ in range(ROUNDS):
            t0 = time.perf_counter_ns(); server.decap_secret(ct); t_clean.append(time.perf_counter_ns() - t0)
            t0 = time.perf_counter_ns(); server.decap_secret(bytes(bad)); t_bad.append(time.perf_counter_ns() - t0)
        mc, mb = statistics.median(t_clean), statistics.median(t_bad)
        ratio = max(mc, mb) / max(min(mc, mb), 1)
        print(f"timing median clean={mc/1e6:.3f}ms bad={mb/1e6:.3f}ms ratio={ratio:.2f}"
              f" {'(suspicious if > 2x outside lab noise)' if ratio > 2 else ''}")

    if failures:
        print("\nCONTRACT FAILURES:")
        for f in failures:
            print("  -", f)
        sys.exit(1)
    print("\ncontract OK")


if __name__ == "__main__":
    main()
