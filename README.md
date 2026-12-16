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

## Harvest-now, decrypt-later: the actual calendar

The honest version of the HNDL threat: nobody publicly has a cryptographically
relevant quantum computer, and expert consensus puts one somewhere in the
2030s, with real error bars. That uncertainty is not a reason to wait — it is
a reason to do arithmetic per data class instead of panicking globally.

The decision rule that survives contact with a board:

| Data secrecy lifetime | Migration urgency | Reasoning |
|---|---|---|
| Secret past ~2040 (health, genomics, state secrets, IP) | Now | Recorded today, opened the day CRQC exists |
| Secret 5–10 years (financial records, comms) | This planning cycle | Borderline; the tail of the migration takes years anyway |
| Ephemeral or rotated secrets (session keys, TLS to short-lived data) | Low | Value decays before the threat matures |

Two nuances people miss. First, the migration *tail* — the last 10% of
legacy systems — reliably takes longer than the first 90%, so "we have time"
burns fast. Second, authentication is a different clock: a forged signature is
devastating the day it is forged, so code signing and firmware verification
have a HNDL problem of their own (signed malware dated today verifies forever).

## What an operator needs to know about Kyber (ML-KEM)

Skip the lattice math; these are the operational facts.

**The three parameter sets, and the only one most will use:**

| Set | Public key | Ciphertext | Shared secret | NIST security |
|---|---|---|---|---|
| ML-KEM-512 | 800 B | 768 B | 32 B | Cat 1 (~AES-128) |
| ML-KEM-768 | 1,184 B | 1,088 B | 32 B | Cat 3 (~AES-192) |
| ML-KEM-1024 | 1,568 B | 1,568 B | 32 B | Cat 5 (~AES-256) |

ML-KEM-768 is where the industry converged (Chrome, Cloudflare, AWS all
defaulted to it). The sizes matter more than the security levels: keys and
ciphertexts are roughly 10–20x larger than an ECDH P-256 exchange, and that
size difference is where every operational problem in this document comes from.

**The API shape is two calls:** `encaps(pk) -> (ct, ss)` on the client,
`decaps(sk, ct) -> ss` on the server. If your crypto library makes this look
complicated, the complexity is the library's, not the algorithm's.

**One property worth knowing:** decapsulation does not fail loudly on a
corrupted ciphertext in the way RSA decryption errors — ML-KEM is designed
with implicit rejection, returning a pseudorandom secret instead of an error,
specifically to kill chosen-ciphertext oracles. If your wrapper surfaces
"decryption failed" errors from Kyber, your wrapper is wrong.

## The hybrid question: X25519+ML-KEM-768

Nobody serious deploys ML-KEM alone. The standard construction is a hybrid:
concatenate a classical ECDH secret with an ML-KEM secret through a KDF
(X25519MLKEM768, the IETF-approved combination; XWing is the standalone draft).
The logic: if Kyber has a surprise weakness, you still have X25519; when
quantum arrives, you still have Kyber. You are protected by whichever survives.

**The costs, honestly:**

- Handshake grows by ~2.3 KB per direction — the ClientHello key share alone
  crosses 1 KB, which breaks assumptions in MTU-sensitive paths
- Every middlebox that inspects TLS has new ClientHello shapes to choke on
- CPU cost is negligible on servers, measurable on embedded clients

**Where hybrids are overkill:** internal east-west traffic between services
whose data dies in hours does not need to pay the size tax. The hybrid belongs
where HNDL applies — external TLS, anything carrying long-lived secrets.

The operational mistake to avoid: letting the hybrid debate stall the
inventory work. Hybrid-or-not is a per-endpoint decision; the inventory is
global and blocking.

## What actually breaks: the failure-mode catalog

From watching early deployments and breaking things in labs, these are the
recurring failures, in rough order of frequency:

**1. Middlebox refusals.** Enterprise TLS-inspection appliances, WAFs, and
load balancers with hardcoded assumptions about ClientHello size or structure
drop or mangle PQ handshakes. The client sees timeouts with no error. This is
the number-one production failure and it is never visible from the server side
alone.

**2. MTU and fragmentation.** A 2.3 KB key share does not fit comfortably in a
single packet chain on constrained links. UDP-based protocols (QUIC, DTLS, and
everything in telco that rides on them) feel this first — initial handshake
packets that exceed the path MTU get dropped silently by some firewalls.

**3. Embedded and legacy clients.** The smart meter, the IP camera, the 2018
firmware on the branch-office router: their TLS stacks have fixed-size key
share buffers. They do not negotiate down gracefully; they fail.

**4. Session resumption asymmetries.** Hybrid handshakes with resumption paths
that quietly drop the PQ part — the connection works, the test passes, and the
post-quantum property silently evaporated on the resumed session.

**5. The paper-compliance trap.** A library "supports ML-KEM" in a version the
estate will not deploy until 2029. The compliance checkbox is checked. The
traffic is still classical.

## The inventory method that actually finishes

The inventory is where migrations die, so run it like recon, not like an
audit. Three sources of truth, none sufficient alone:

**1. Config truth.** Scan what is running: TLS versions and suites from
network scans (`ssl-enum-ciphers` and friends), VPN gateway configs, SSH KEX
algorithms, VPN IPsec proposals. This finds what the machines say.

**2. Code truth.** Grep the source and dependency trees for crypto library
imports (OpenSSL, BouncyCastle, wolfSSL, mbedTLS, python `cryptography`,
Go `crypto/tls`...) and for hardcoded algorithms. This finds what the
applications say.

**3. Certificate truth.** Parse every certificate's key type and expiry. The
certificate inventory doubles as the migration calendar: a cert expiring in
2027 is a natural migration slot; an RSA-4096 root expiring in 2038 is a
different conversation entirely.

Merge them into one register with a row per crypto-relevant endpoint, and give
every row three fields: key exchange type, data-secrecy class (the HNDL table),
and changeability (config / code / hardware / unfixable). The register, not
the algorithm choice, is the project.

The senior shortcut: the network team already has most of this in flow data
and firewall logs. The security team that asks them nicely gets a month ahead.

## Crypto agility: what the word should mean

Vendors say "crypto-agile" to mean "someday you'll be able to swap the
algorithm." The operational definition is narrower and checkable: **the time
and risk to replace a key-exchange algorithm everywhere it runs, without a
flag day.** Anything else is marketing.

What agility actually requires:

- **Algorithm IDs at every trust boundary.** Protocols that hardcode "the key
  exchange" cannot be migrated; protocols that negotiate it can. This is why
  TLS survived its entire history of suite churn and IPsec IKEv1 did not.
- **Key metadata that travels with keys.** A key store where you cannot tell
  what algorithm a key belongs to without loading it is not agile, it is a
  landfill.
- **Two-algorithm operation.** Real agility means running old and new side by
  side per endpoint — which is exactly what the hybrid construction gives you
  for free on the KEM side. Plan verification, not just negotiation.
- **A tested rollback.** The first time you enable a PQ suite fleet-wide, you
  need the off-switch rehearsed. Any feature whose rollback is untested is not
  a feature, it is a bet.

The audit question that cuts through vendor slides: *"Show me you changed the
key exchange algorithm on a running system. Show me the rollback."*

## Vendor reality, 2026

What the estate's actual vendors can do today, from deployment experience and
their public roadmaps — treat every row as "verify against your firmware
train," because vendor PQ support is a moving floor:

- **TLS edge (CDN, cloud LBs):** furthest along. X25519MLKEM768 is generally
  available on the big hyperscalers and CDNs; enabling it is often a config
  change. This is the fastest real win in the whole program.
- **Enterprise TLS inspection / WAF / LB appliances:** the weak point. Several
  major vendors shipped PQ inspection support late or partially; unpatched
  fleets silently break or, worse, silently strip PQ from the handshake.
- **VPN gateways (SSL and IPsec):** IKEv2 RFC 9370 multiple-KEX support is
  shipping unevenly; SSL-VPN PQ support varies by model generation. Expect the
  hardware-refresh conversation here; budgets hide in it.
- **SSH:** OpenSSH has had hybrid NTRU/X25519-style options for years and
  ML-KEM hybrids are landing; the estate's PuTTY and old OpenSSH clients are
  the tail.
- **HSMs and smartcards:** ML-KEM keygen/encaps support exists on current
  generations; anything in a 2016-generation HSM is a procurement cycle.
- **Telco core:** vendor roadmaps are the slowest of all — see the telco
  section later.

The pattern: encryption-only endpoints are easy, anything that terminates,
inspects, or signs is where the years go.

## The signature side hurts more than the KEM side

Everyone plans for Kyber and forgets that signatures are the harder half of
the migration. ML-DSA (Dilithium, FIPS 204) public keys are ~1.3–2.6 KB and
signatures ~2.4–4.6 KB — versus ~70–500 bytes for ECDSA chains today. That
size lands in places with hard structural limits:

- **TLS certificate chains:** a full PQ chain pushes tens of KB through the
  handshake; fine for broadband, painful for embedded
- **Firmware images:** signature overhead per signed object multiplies across
  OTA update channels sized years ago
- **Code signing:** build pipelines, notarization services, and the Windows
  Authenticode ecosystem all have size and format assumptions to unwind
- **PKI itself:** cross-certification, name constraints, and the CA ecosystem
  move on certificate-lifecycle timescales — years by design

The sequencing consequence: **KEM work is a configuration project; signature
work is a PKI and procurement project.** They have completely different clocks.
Estates that start signature migration later than KEM migration end up with
quantum-safe key exchange protecting sessions authenticated by classical
signatures — which fixes HNDL (the data-secrecy problem) but leaves the
authentication window open. That is the correct order anyway: HNDL is the
near-term threat; forged-identity is the day-one-of-CRQC threat. But make the
trade-off consciously and write it down.

## Sequencing: what moves first

Given the inventory register from earlier, the ordering writes itself. The
decision path I use:

**Wave 1 — external TLS with long-lived secrets.** Internet-facing TLS where
HNDL applies, on infrastructure that already supports X25519MLKEM768. Fastest
risk reduction per unit of effort; usually weeks, not months. Roll out with
PQ-preference negotiation, watch handshake failure rates per client-class, roll
back per-endpoint if a client cluster breaks.

**Wave 2 — the internal crown jewels.** Service-to-service traffic carrying
long-lived secrets (the database replication stream, the key distribution
service, the backup pipeline). These are config/code changes on infrastructure
you own — no third-party dependency, and the data classes demand it.

**Wave 3 — remote access.** VPN gateways and their clients, together, because
a gateway without PQ clients is a promise, not a capability. Expect the
hardware-refresh negotiation; start it early, it is the long pole.

**Wave 4 — signatures and PKI.** The slowest clock: certificate authorities,
code signing, firmware signing. Start the CA conversation in wave 1 so it can
land by wave 4.

**Not in any wave — the unfixable.** Systems that cannot change and cannot be
retired get a compensating control or a documented risk acceptance with an
owner and an expiry. "We'll replace it eventually" is not a control; it is a
deferral pretending to be one.

## How to test a PQ deployment without lying to yourself

The deployment test that matters is not "does the handshake complete." It is:

**1. Negotiation truth from the wire.** Capture real handshakes (or read
TLS key logs) and verify the negotiated group is actually the hybrid —
`X25519MLKEM768`, not `X25519` because the client fell back. Fallback is the
silent failure mode: everything works, nothing is quantum-safe. Alert on the
fallback rate per client-class; a falling PQ rate after an upgrade is an
incident.

**2. The middlebox matrix.** Before fleet rollout, test every TLS-touching
middlebox in the path — inspection appliances, WAF, LB, the DLP tools — with
hybrid handshakes. The test matrix is derived from the network map, not from
the vendor's compatibility list.

**3. Client-class census.** Your user-agent and client-version telemetry tells
you exactly which client classes will fail or fall back. Size the blast radius
before rollout, not after the ticket queue fills.

**4. MTU-sensitive paths.** QUIC and DTLS endpoints, mobile networks, the
branch-office links with 1,400-byte MTUs: handshake-success testing there, not
just datacenter-to-datacenter.

**5. Performance honesty.** Measure the handshake latency distribution before
and after, per region. The CPU cost is negligible; the size cost is real on
lossy paths. If nobody measured, the answer in the steering committee is
anecdote, and anecdotes lose to a skeptical CFO.

## The attacker's view of your migration

Red-team perspective on PQ estates, because the migration creates its own
attack surface:

- **Downgrade is the new legacy.** During the years of hybrid coexistence,
  every endpoint supports classical fallback. An active attacker (or a
  position at the middlebox) wants the fallback negotiated. Watch for tooling
  that strips PQ groups from ClientHello — TLS inspection gear effectively
  does this by design, which means your own security stack may be your
  largest downgrade oracle.
- **Hybrid implementation bugs are fresh attack surface.** The concatenation
  KDF, the dual-key handling, the new negotiation states: code paths with
  months, not years, of review hours. The churn-analysis instinct applies —
  the freshest code in TLS stacks right now is the PQ code.
- **Inventory leaks.** PQ support is fingerprintable; an external scan
  reveals which gateways upgraded and which did not. That is a roadmap of
  your weakest crypto endpoints, published to anyone who scans.
- **The un-updated tail is the target.** Nobody attacks the hybrid handshake;
  they attack the legacy endpoint still inside the trust boundary that the
  hybrid traffic trusts.

None of this argues against migrating. It argues for migrating with the same
adversarial testing you would apply to any other change to the trust boundary.

## Governance: writing it down so it survives

The migration outlives the people who start it, so the artifacts matter:

- **The crypto register** (from the inventory section) is a living document
  with an owner. If it lives in a spreadsheet last touched by someone who
  left, the migration is restarting in eighteen months.
- **Risk acceptances have owners and expiries.** "Legacy VPN stays classical
  until refresh, accepted by Head of Infra, revisited Q3 2027" is governance.
  "We are aware of the risk" is a sticky note.
- **The HNDL data-class table belongs to the data owners,** not to security.
  Security proposes the classes; the business says which data lives where and
  how long it matters. A secrecy-lifetime judgment made by security alone will
  be second-guessed by the business the first time it costs money.
- **Board language:** the one-slide version is "data recorded today can be
  opened the day a quantum computer exists; here is the percentage of our
  long-lived-secret traffic that is protected now, and the curve." Trends,
  not completion claims.

The audit hook that keeps it real: external assessment of the register's
accuracy. A register that claims 90% coverage but scans at 60% has a process
problem, not a documentation problem.

## The honest counterargument

Steel-manning the "wait" position, because a migration plan that cannot argue
against itself is a plan for a calm world:

**"CRQC timelines have slipped before."** True. But HNDL does not care when
the computer arrives — it cares when the data loses value. The wait position
only wins for data whose secrecy dies before the earliest credible CRQC date,
and that is a claim about *your data*, which is checkable. Do the check; let
the result argue, not the anxiety.

**"Hybrid protocols might have bugs we inherit."** Also true, and the
counter-logic is symmetric: if ML-KEM is broken, the hybrid is as safe as
today; if X25519 is broken, the hybrid is as safe as ML-KEM alone. The joint
construction is weaker than the stronger component only if the *combination*
itself is broken, and XWing-style KDF constructions have had serious review.
The residual risk is implementation freshness, which is a testing problem,
not a reason to keep all your eggs in the classical basket.

**"The estate cannot afford it."** Then the inventory tells you what fraction
you *can* afford, and that fraction is the answer to "what are we doing about
quantum risk?" — a much better answer than a program that never starts.

The strongest version of waiting is not "do nothing"; it is "inventory now,
migrate the HNDL-critical traffic, and re-evaluate timelines annually." Which
is, at that point, just... the plan in this document, minus the drama.

## One hybrid TLS rollout, start to finish

A concrete trace of a wave-1 deployment, with the artifacts each step leaves:

1. **Register row created.** `api.corp.example:443 — ECDHE-RSA — data class:
   long-lived — changeable: config`. The row cites its scan source and date.

2. **Client-class census.** Telemetry shows 94% of connections are modern
   browsers (PQ-capable), 5% enterprise Python clients (depends on OpenSSL
   build), 1% an ancient kiosk fleet (will fail or fall back — accepted with
   ticket reference).

3. **Middlebox matrix passes.** The inspection appliance in DC2 rejects the
   hybrid ClientHello — vendor hotfix applied and verified before rollout.
   This is the step that saves the incident.

4. **Canary rollout.** 1% of traffic, PQ-preferred. Fallback rate monitored;
   latency P99 compared. First real fallback spike: the enterprise Python
   clients linking a distro OpenSSL without the hybrid — pinned, and a
   remediation ticket with an owner.

5. **Fleet rollout** in maintenance windows per region. Rollback rehearsed the
   week before: the off-switch is one config flag, tested.

6. **Verification from the wire.** Post-rollout capture confirms negotiated
   group is `X25519MLKEM768` on 99.2% of sessions; the residual is the kiosk
   fleet, documented in the register row.

7. **Register updated, board slide gets its data point:** external TLS
   long-lived-secret coverage: 0% → 87% in six weeks. The curve exists now,
   and the next region is a copy of this trace, not a new project.

## Telco overlay: 3GPP and GSMA context

For operator estates, the migration inherits telecom's own clock and
institutions:

- **3GPP TS 33.210/33.310** govern the network-domain security (NDS/IP) and
  the PKI behind it — Zy12/Operator certificate profiles. PQ support there
  follows the standards' amendment cycle, which trails NIST by years. Plan
  around the profile updates, not vendor press releases.
- **GSMA FS.31 / FS.40** baseline and post-quantum guidance documents are the
  operator-facing control catalog; map the migration waves onto FS controls so
  the program reads natively to a telco auditor.
- **Subscriber-identity protection** (SUCI in 5G) already uses ECIES with
  curve keys — the home network's protection of the IMSI is a concrete,
  standard-anchored PQ candidate inside the core, and it is on operator
  roadmaps ahead of most transport work.
- **Interconnect reality:** NDS/IP links to roaming partners move at the
  pace of the slowest peer and the commercial calendar. The interconnect PQ
  conversation is bilateral; the security team cannot close it alone, and
  pretending otherwise produces plans that quietly never execute.
- **The signaling-estate trap:** Diameter and SS7-adjacent infrastructure
  often runs long-lived appliances with no PQ path at all. Those belong in the
  "unfixable" register category with compensating segmentation controls.

The telco-specific sequencing rule: mobile-core transport that crosses
interconnect or carries long-lived subscriber data leads; the access edge
follows the handset ecosystem, which is slower than every other clock here.

## Detection content for the migration period

The coexistence years are observable, so instrument them. The SOC should see
the migration, not discover it from a user complaint:

- **PQ adoption rate per service:** negotiated-group distribution from TLS
  telemetry (wire captures or key logs), trended. A drop in the ML-KEM share
  after any change window is an alert — it means something started downgrading.
- **Fallback spikes per client-class:** the census from the testing section
  gives expected fallback baselines; alert on deviation. New fallback sources
  are either new unmanaged clients or something stripping PQ in the path —
  both worth a look.
- **Middlebox rejection signatures:** RST-after-ClientHello patterns from the
  inspection appliances. When the WAF firmware changes, this catches it before
  the customers do.
- **Register-drift alarms:** periodic external scans comparing observed key
  exchange against the crypto register. A service whose register row says
  "hybrid" and whose wire says "X25519" is either drifted or lying — both are
  findings.

Sigma-rule-ready log sources: TLS key logs (SSLKEYLOGFILE-based sampling),
network flow metadata with JA3/JA4 fingerprints (PQ-capable clients have
distinct fingerprints — the same fingerprinting attackers use to find your
weak endpoints), and the appliances' own handshake logs where they exist.

The senior framing: during coexistence, "which of my traffic is still
classical" is a security metric with a dashboard, and its owner should be the
same team that owns the register.

## Implementation pitfalls and what auditors check

For the engineers touching the libraries — the bugs that matter:

- **Constant-time discipline.** Kyber's reference implementations are
  constant-time; ports and vendor forks are not, by default. The known class
  (decapsulation on secret-dependent paths, Keccak-f variants — the
  KyberSlash division-timing issue in late 2023 is the canonical example) is
  exploitable in multi-tenant and co-located settings. Use the reference or
  audited implementations; if you must port, budget for side-channel review.
- **Implicit rejection, not error paths.** Again: a decapsulate that returns
  an error on malformed ciphertext reintroduces the oracle ML-KEM was designed
  to kill. Wrapper libraries have shipped this. Test it: malformed ciphertexts
  must return pseudorandom secrets and complete in constant time.
- **Key-combination KDF discipline.** In hybrids, the classical and PQ secrets
  must be combined in a reviewed construction (HMAC-based, domain-separated —
  XWing's KDF). Rolling your own concat-and-hash is how a hybrid becomes
  weaker than either half.
- **Randomness.** ML-KEM encapsulation consumes randomness; a bad RNG breaks
  it exactly as badly as it broke RSA keys in 2012-era Debian. The HSM or
  platform RNG source for Kyber keys deserves the same audit the RSA ones got.
- **What auditors check:** FIPS 140-3 validation status of the module, the
  constant-time claims' evidence, and the key-generation entropy source. Have
  the answers before the assessment, not during it.

## The senior view

**What stops working at scale.** The per-endpoint decision process that works
for fifty endpoints collapses at fifty thousand. At fleet scale the migration
becomes an engineering platform: the register drives automation (config
generation from the register, not hand-edits), the rollout system reuses the
same progressive-delivery machinery as any other fleet change, and the
crypto-agility abstraction stops being a library concern and becomes an
infrastructure product with an SLA. The senior contribution is designing the
*migration machine*, not migrating endpoints by hand.

**What senior engineers do differently.** They resist the algorithm
conversation until the inventory exists; they price the unfixable tail early
(procurement and hardware refresh are the real critical path, and they start
those conversations in week one); and they keep the honest counterargument
alive in the steering committee, because a migration that cannot explain its
own urgency gets cancelled by the first budget cycle that hurts.

**Where it chains.** The inventory method is reconnaissance discipline
(`osint-methodology-notes`, `recon-automation`); the failure-mode catalog and
middlebox matrix reuse `proxy-waf-assessment-notes` and
`load-balancer-security-review`; the downgrade-oracle and attacker-view
analysis extends `ssl-tls-configuration-review` and `detection-evasion-research`;
the governance artifacts pair with `risk-assessment-method-notes` and
`nist-csf-mapping-playbook`; and the telco overlay plugs into `telco-security-notes`
and `gsma-fs-baseline-notes`.

## The 90-day plan (what I would run this week)

**Days 1–30 — see.**
- Stand up the crypto register; run config/code/cert collection across the
  three sources of truth. Deliverable: every key-exchange endpoint in one
  register with data class and changeability.
- Classify data by secrecy lifetime with the data owners (the HNDL table).
- Start the VPN/hardware refresh conversation with procurement — the long
  pole starts now, on a one-page memo.

**Days 31–60 — prove.**
- Enable X25519MLKEM768 on one internet-facing TLS endpoint you control
  end-to-end (canary first, middlebox matrix before, fallback alerts wired).
- Build the negotiated-group dashboard; own the "percent classical" metric.
- Vendor verification: firmware-level PQ support confirmed or refuted for the
  top ten TLS-touching products in the estate. Written answers, not roadmap
  slides.

**Days 61–90 — scale the proof.**
- Roll out wave-1 to the remaining external TLS on current infrastructure.
- Take the first signature-side step: open the CA/code-signing PQ conversation
  with a dated decision point.
- Publish the board slide: coverage curve, top five blockers, the unfixable
  list with owners and expiries.

Ninety days does not finish a migration. It converts it from a topic into a
program with a curve, an owner, and a budget line — which is the only form
that survives contact with an organization.


## The lab

Working tools, not diagrams. Each one maps to a section above:

| File | What it does | Section |
|---|---|---|
| [`lab/pq-negotiation-check.py`](lab/pq-negotiation-check.py) | Active probe: which group did the handshake actually negotiate? PQ/classical verdict per endpoint, exit-code wired for change-window gates. | Testing |
| [`lab/crypto-inventory-scan.sh`](lab/crypto-inventory-scan.sh) | Config-truth collector: SSH KEX, cert key types/expiries, listeners → TSV for the register. | Inventory |
| [`lab/mtu-probe.py`](lab/mtu-probe.py) | Does a PQ-sized ClientHello survive the path? Fragment-limited OpenSSL probes find the silent-drop wall. | Failure modes |
| [`lab/mlkem-implicit-rejection-test.py`](lab/mlkem-implicit-rejection-test.py) | CI test for the FIPS 203 behavior contract: corrupted ciphertexts must return pseudorandom secrets, not errors. Catches wrapper oracles. | Pitfalls |
| [`configs/nginx-hybrid.conf`](configs/nginx-hybrid.conf) | nginx + OpenSSL ≥ 3.5 hybrid config, with the resumption trap commented where it bites. | Testing |
| [`lab/register-template.csv`](lab/register-template.csv) | The register format with one honest row included (the kiosk fleet, accepted with an owner). | Governance |
| [`lab/register-drift-check.py`](lab/register-drift-check.py) | Register vs. wire truth. A register that is never falsified is decoration. | Governance |
| [`lab/sigma-pq-fallback.yml`](lab/sigma-pq-fallback.yml) | Detection: fallback spikes and middlebox rejections during coexistence. | Detection |

Quick start:

```bash
python lab/pq-negotiation-check.py api.corp.example:443     # is it actually PQ?
bash  lab/crypto-inventory-scan.sh register-raw.tsv          # build the register
python lab/mlkem-implicit-rejection-test.py                  # test your wrapper, not the reference
python lab/register-drift-check.py register.csv              # keep the register honest
```

Everything assumes OpenSSL ≥ 3.5 for hybrid groups and liboqs-python for the
ML-KEM contract test. Lab-grade tools: good enough to gate a rollout, not a
substitute for the audit trail a regulated environment needs.

---

Open to senior offensive security roles anywhere — remote, hybrid, or
relocation. LinkedIn: https://www.linkedin.com/in/hasan-adib-ara/
