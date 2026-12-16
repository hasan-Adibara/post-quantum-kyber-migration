# Post-quantum migration, run like an engagement

By Hasan Adibara ([LinkedIn](https://www.linkedin.com/in/hasan-adib-ara/)).

Most post-quantum content is either math or marketing. This is neither: it is
the working notes from planning a real migration to CRYSTALS-Kyber (ML-KEM,
FIPS 203) — what actually breaks, what actually matters, and what I would run
this week if someone handed me an estate and a deadline.

The document grows in iterations, the same way my hunting campaigns do: each
pass adds a section, pressure-tests the previous one, and keeps the honest
counterarguments attached. Twenty passes, then it ships.

---

## The problem is an inventory, not a cipher

The mistake everyone makes first: treating this as a question about algorithms.
The algorithm is decided — ML-KEM for key exchange, ML-DSA for signatures, both
standardized, both with reference implementations. The actual problem is that
nobody knows where the RSA and ECDH live. Every estate I have looked at runs
cryptography its security team cannot enumerate: TLS termination here, VPN
there, code signing somewhere in a build server nobody owns, keys in HSMs,
keys in YAML files, keys burned into firmware shipped in 2019.

So the migration starts as reconnaissance. Before anyone picks a cipher suite,
answer three questions:

1. Which systems perform key exchange that an attacker can record today?
2. Which of those conversations carry data that must stay secret past 2035?
3. Which ones can be changed without a hardware refresh?

Question 2 is the one that sets the calendar, because it is the only one about
risk rather than compliance.

