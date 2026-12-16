#!/usr/bin/env python3
"""mlkem-implicit-rejection-test.py -- verify your ML-KEM backend is not
reintroducing the chosen-ciphertext oracle.

FIPS 203 behavior contract: decapsulation of a malformed/corrupted ciphertext
must return a pseudorandom shared secret (implicit rejection) in constant
time -- NOT raise an error and NOT take a secret-dependent code path.

Backends, in preference order:
  * liboqs-python  (pip install liboqs-python; needs the liboqs native lib --
    note: the PyPI package literally named "oqs" is a DIFFERENT project)
  * kyber-py       (pip install kyber-py; pure-Python ML-KEM, no native deps)

Tests:
  1. clean encaps/decaps round-trip
  2. corrupted-ciphertext decaps == pseudorandom secret, no exception
  3. coarse timing flatness across clean vs corrupted inputs (lab indicator)
  4. 100-way single-bit corruption sweep: no oracle hits allowed

Wire it into CI against the backend you actually ship, not only the reference.
"""
import statistics
import sys
import time

KEM_NAME = "ML-KEM-768"
ROUNDS = 50


def load_backend():
    """Prefer liboqs; fall back to kyber-py. Returns (backend, name)."""
    try:
        import oqs  # liboqs-python
        class LibOQS:
            def keygen(self):
                kem = oqs.KeyEncapsulation(KEM_NAME)
                pk = kem.generate_keypair()
                return pk, kem
            def encaps(self, pk):
                kem = oqs.KeyEncapsulation(KEM_NAME)
                ct, ss = kem.encap_secret(pk)
                return ss, ct, kem
            def decaps(self, kem, ct):
                return kem.decap_secret(ct)
        return LibOQS(), "liboqs-python"
    except ImportError:
        pass
    try:
        from kyber_py.ml_kem import ML_KEM_768 as K
        class KyberPy:
            def keygen(self):
                return K.keygen()
            def encaps(self, pk):
                ss, ct = K.encaps(pk)
                return ss, ct, None
            def decaps(self, _, ct):
                return K.decaps(SK, ct)
        return KyberPy(), "kyber-py"
    except ImportError:
        sys.exit("no backend: pip install kyber-py  (or liboqs-python)")


backend, backend_name = load_backend()
SK = None  # set after keygen for the kyber-py decaps signature


def main():
    global SK
    failures = []

    pk, sk = backend.keygen()
    SK = sk

    # 1. clean round-trip
    ss_client, ct, client_ctx = backend.encaps(pk)
    ss_server = backend.decaps(client_ctx, ct)
    if ss_client != ss_server:
        failures.append("clean round-trip mismatch")
    else:
        print(f"[{backend_name}] clean round-trip: OK (ct={len(ct)} B, ss={len(ss_client)} B)")

    # 2. corrupted ciphertext: implicit rejection contract
    bad = bytearray(ct); bad[0] ^= 0xFF
    try:
        ss_bad = backend.decaps(client_ctx, bytes(bad))
        if ss_bad == ss_client:
            failures.append("corrupted ct returned the REAL shared secret (oracle!)")
        elif ss_bad == b"\x00" * len(ss_client):
            failures.append("corrupted ct returned all-zeros (useless placeholder)")
        else:
            print("corrupted ct: pseudorandom secret returned, no exception (implicit rejection OK)")
    except Exception as e:
        failures.append(f"corrupted ct raised {type(e).__name__}: {e} (error-path oracle)")

    # 3. coarse timing flatness (lab indicator, NOT a side-channel audit)
    t_clean, t_bad = [], []
    for _ in range(ROUNDS):
        t0 = time.perf_counter_ns(); backend.decaps(client_ctx, ct); t_clean.append(time.perf_counter_ns() - t0)
        t0 = time.perf_counter_ns(); backend.decaps(client_ctx, bytes(bad)); t_bad.append(time.perf_counter_ns() - t0)
    mc, mb = statistics.median(t_clean), statistics.median(t_bad)
    ratio = max(mc, mb) / max(min(mc, mb), 1)
    print(f"timing median clean={mc/1e6:.3f}ms bad={mb/1e6:.3f}ms ratio={ratio:.2f}"
          f" {'(suspicious if > 2x; pure-python backends will fluctuate)' if ratio > 2 else ''}")

    # 4. corruption sweep: no single-bit corruption may return the real secret
    oracle_hits = 0
    for i in range(100):
        b = bytearray(ct)
        b[i % len(b)] ^= (1 << (i % 8))
        if backend.decaps(client_ctx, bytes(b)) == ss_client:
            oracle_hits += 1
    if oracle_hits:
        failures.append(f"{oracle_hits}/100 corrupted cts returned the real secret")
    else:
        print("100-way corruption sweep: no oracle hits")

    if failures:
        print("\nCONTRACT FAILURES:")
        for f in failures:
            print("  -", f)
        sys.exit(1)
    print(f"\ncontract OK ({backend_name} backend)")


if __name__ == "__main__":
    main()
