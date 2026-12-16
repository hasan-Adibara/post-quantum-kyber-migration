#!/usr/bin/env python3
"""register-drift-check.py -- compare the crypto register against wire truth.

Reads the register CSV, probes each endpoint with pq-negotiation-check logic,
and reports rows where the register claims one thing and the wire says another.
The register that is never falsified is decoration, not governance.
"""
import csv
import subprocess
import sys

def main(register_path):
    rows = list(csv.DictReader(open(register_path)))
    drift = []
    for r in rows:
        ep = r["endpoint"]
        try:
            out = subprocess.run(
                ["python", "pq-negotiation-check.py", ep, "--json"],
                capture_output=True, text=True, timeout=30)
            import json
            res = json.loads(out.stdout)[0]
        except Exception as e:
            drift.append((ep, f"probe failed: {e}"))
            continue
        claimed = r["pq_status"].lower()
        observed = "pq" if res.get("pq") else ("classical" if res.get("group") else "unreachable")
        if claimed not in observed and observed != "unreachable":
            drift.append((ep, f"register={claimed} wire={observed} ({res.get('group')})"))
    if drift:
        print("REGISTER DRIFT:")
        for ep, why in drift:
            print(f"  {ep:45} {why}")
        sys.exit(1)
    print(f"register agrees with the wire on {len(rows)} rows")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "register.csv")
