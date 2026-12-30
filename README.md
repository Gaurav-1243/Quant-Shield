# QuantShield

QuantShield is a working reference implementation of an enterprise post-quantum security and
resilience platform: identity and device trust, policy-driven access enforcement at a gateway,
post-quantum cryptography for stored data and signed manifests, detection and alerting, encrypted
recovery with dual control, and a hash-chained audit trail — all wired together and exercised by an
automated 22-step end-to-end demonstration.

It is a reference build, not a certified product. What is implemented, how it was tested and where
the gaps are is documented below and in the accompanying documentation package.

```
Browser ──► Control Platform (FastAPI :8000)  ── SQLite/PostgreSQL
              │  ├─ RootTrust / IdentityGuard  (accounts, passkeys, MFA, sessions)
              │  ├─ AccessGuard                (policy engine, live risk, obligations)
              │  ├─ DataGuard                  (ML-KEM-768 + AES-256-GCM envelopes, ML-DSA-65 manifests)
              │  ├─ ThreatGuard                (detection rules, statistical + Isolation Forest anomaly, YARA/EICAR scan)
              │  ├─ RecoveryGuard              (encrypted + signed backups, dual-control restore, drills)
              │  └─ Audit                      (hash-chained, verifiable log)
              │
Client ─────► Gateway (:8080) ──decision──► Control Platform ──► upstream app (:8090)
              │  ALLOW / DENY / STEP_UP / RESTRICT / QUARANTINE, fail-closed on control-plane loss
              └─ Linux Server Agent (heartbeats, FIM, inventory, scanning, signed update verification)
```

## Component status

| Component | Status | Notes |
| --- | --- | --- |
| RootTrust / IdentityGuard | **TESTED** | Argon2id passwords, lockout, TOTP MFA, WebAuthn passkeys, hashed session tokens, device-bound login |
| AccessGuard | **TESTED** | Priority-ordered policies, conditions, risk escalation (STEP_UP ≥70, RESTRICT ≥85), default deny |
| QuantumGuard / crypto adapters | **TESTED** | `cryptography` native ML-KEM-768/1024, ML-DSA-65/87, AES-256-GCM, HKDF, X25519, documented hybrid; SLH-DSA reported unavailable (never faked) |
| DataGuard | **TESTED** | Envelope-encrypted files, signed manifests, verify, controlled tamper demo, alerting on integrity failure |
| ThreatGuard | **TESTED** | Rule detections, advisory anomaly scores (MAD + Isolation Forest), YARA when available, EICAR scan path |
| RecoveryGuard | **TESTED** | AES-256-GCM archives, ML-DSA-65 manifests, read-only storage, verify, drill, separation-of-duties restore |
| Gateway | **TESTED** | Signed decision calls (HMAC-SHA256 + nonce), per-source and per-session rate limits, all five decisions enforced |
| Linux Server Agent | **TESTED** | Enrolment, signed heartbeats, inventory, FIM baseline/report, process observation, signed update verification |
| Control Platform API | **TESTED** | ~90 endpoints, RBAC, audit on every mutation, dashboard aggregation |
| Admin Dashboard | **TESTED (build)** | React 18 + TypeScript + Vite, 8 operational views against the real API; production build served by the control plane |
| Audit & monitoring | **TESTED** | Hash chain verified after tampering a row; `/api/audit/verify` reports the first bad entry |
| Docker Compose deployment | **NEEDS VALIDATION** | Manifests and image build files reviewed and YAML-validated; the Docker CLI was not available in the build environment, so `docker compose up` was not executed here |
| Alembic migrations | **TESTED** | `upgrade head` creates 27 tables, `alembic check` reports no drift, `downgrade base` works |
| PostgreSQL | **PARTIAL** | Supported via SQLAlchemy/Alembic and the compose file; the automated suite runs on SQLite only |
| TPM2 attestation | **PARTIAL** | Device trust ceilings by attestation type; TPM quote signatures are recorded but not validated |
| SLH-DSA (FIPS 205) | **UNAVAILABLE** | Not exposed by the pinned `cryptography` build; reported as unavailable rather than emulated |

## Quick start (Linux, WSL2 or macOS)

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
scripts/dev/start.sh --build-dashboard     # control plane :8000, gateway :8080, demo app :8090
```

Open <http://127.0.0.1:8000/> and sign in with a seeded development account (a device identifier is
required because sessions are device-bound):

| Account | Password | Device identifier | Role |
| --- | --- | --- | --- |
| `admin@quantshield.example.com` | `ChangeMe!QuantShield2026` | `dev-admin-workstation` | admin |
| `analyst@quantshield.example.com` | `Analyst!QuantShield2026` | `dev-analyst-laptop` | analyst |
| `priya@quantshield.example.com` | `Priya!QuantShield2026` | `dev-priya-laptop` | user |
| `recovery@quantshield.example.com` | `Recovery!QuantShield2026` | `dev-recovery-console` | recovery operator |

These are development fixtures created by the bootstrap; change or remove them before exposing the
service to anything but localhost. Stop the stack with `scripts/dev/stop.sh`.

Windows note: run the same commands inside WSL2. If your checkout lives on `D:`, keep the virtualenv
and `var/` there too (`/mnt/d/...`) to avoid slow `ext4`-crossing I/O.

### Manual start (equivalent)

```bash
.venv/bin/quantshield-api --port 8000                 # control plane + dashboard
.venv/bin/quantshield-gateway --port 8080 --upstream http://127.0.0.1:8090
.venv/bin/python -m uvicorn demo_app.main:app --port 8090 --app-dir apps/demo-protected-app
```

## Gateway status page

`http://127.0.0.1:8080/` renders a public status page for the enforcement point: node id, version,
uptime, served/denied counters and the protected route table. Clicking a route demonstrates real
enforcement — without a session every request is `403 DENY`, and unknown paths stay `404 DENY`. The
page is served locally by the gateway: it never calls the control plane and never exposes the
gateway API key. `/health`, `/status` and `POST /authorize` remain the machine-facing endpoints.

## End-to-end demonstration

```bash
.venv/bin/quantshield-demo            # or: .venv/bin/python scripts/demo/e2e_demo.py
```

23 steps / **50 checks**, all passing on the current commit, including:

1. administrator login on an enrolled device, with an audit record;
2. ALLOW through the gateway for a permitted resource (decision latency recorded);
3. DENY for an unregistered device and DENY after device revocation;
4. a protecting policy that requires step-up for finance data;
5. DataGuard encryption (ML-KEM-768 wrapped AES-256-GCM), ML-DSA-65 signed manifest;
6. deliberate ciphertext tampering → AEAD authentication failure, `data.integrity.failure` event,
   `DAT-001` alert, dashboard visibility;
7. encrypted + signed backup, verified restore into a disposable directory, byte-for-byte check;
8. a device that holds its own ML-DSA key: login without a signature is refused, the signed
   challenge is accepted, and the replayed challenge is refused again;
9. audit hash-chain verification.

The JSON result is written to `var/demo_report.json`. The demo creates its own users, devices and
files in an isolated `var/` tree; it does not depend on pre-existing state.

### Verify it as an attacker, not as the author

```bash
.venv/bin/python scripts/demo/verify_live.py   # 32 checks against a running stack
```

`verify_live.py` is a second client, written separately from the demo, that tries the things an
attacker would: forged and borrowed sessions, a signature from the wrong key, a replayed
challenge, plaintext on disk, a tampered envelope, a revoked device, and an API that claims a
capability it does not have. It exits non-zero the moment the platform becomes permissive, and CI
runs it after the demo on every push.

### Simulate an attack (the part judges remember)

```bash
.venv/bin/python scripts/demo/attack_sim.py                    # 16 scenarios against the live stack
.venv/bin/python scripts/demo/attack_sim.py --include-outage   # also stops the control plane, checks fail-closed
```

Each scenario is an attempt written the way an attacker would try it, and it only passes when the
platform refuses the attempt:

| Attack | What it proves |
| --- | --- |
| 5 wrong passwords then the right one | lockout after `max_failed_logins`, `423` |
| forged / unsigned JWT | tokens are signed, not decorative |
| stolen session replayed from another device | session is bound to the device it was issued to |
| login naming someone else's trusted device | `403`, device ownership is checked |
| password with no device signature | key-holding devices must prove possession |
| signature from an attacker-generated key | the public key on file is the only one that works |
| replayed challenge/signature | challenges are single use |
| standard user creates an admin account | RBAC, `403` |
| standard user pulls the restricted export | policy, not authentication, decides |
| `../` and `%2F` route confusion at the gateway | routes normalise, no traversal |
| plaintext hunt across every stored artifact | nothing readable lands on disk |
| request a legacy bulk cipher | AES-256-GCM is not negotiable |
| flip a byte in the stored envelope | hash + AEAD detect it, download returns `409` |
| upload the EICAR test payload | rejected `422` by the scanner before it is stored |
| rewrite an audit row in the database | `/api/audit/verify` turns `valid: false` (row restored afterwards) |
| stop the control plane mid-run | gateway answers `503`, never `ALLOW` |

The report lands in `var/attack_report.json`; the exit code is non-zero the moment any scenario
gets through. CI runs it after the demo and after `verify_live.py`.

## Running it on Windows (WSL2)

```powershell
wsl --install -d Ubuntu            # once, then open Ubuntu
```

Inside WSL:

```bash
sudo apt update && sudo apt install -y python3.11 python3.11-venv build-essential
git clone https://github.com/Gaurav-1243/Quant-Shield.git && cd Quant-Shield
python3.11 -m venv .venv && .venv/bin/pip install -e ".[dev]"
scripts/dev/bootstrap.sh && scripts/dev/start.sh
.venv/bin/python -m pytest -q                     # 141 passed
.venv/bin/python scripts/demo/e2e_demo.py         # 50/50
.venv/bin/python scripts/demo/attack_sim.py       # 16/16 defended
```

Browse to `http://localhost:8000/` from Windows — WSL2 forwards loopback automatically. Keep the
checkout and `var/` inside the Linux filesystem (`~/Quant-Shield`, not `/mnt/c/...`); SQLite over
the Windows boundary is slow and file locking is unreliable.

## Before you expose it beyond localhost

The prototype enforces its own rules, but a deployment can still undo them from the outside:

* Publish **only** the gateway (and a TLS terminator). Never expose the control plane or the
  upstream app — `deploy/docker/docker-compose.yml` already leaves the demo upstream unpublished,
  and the gateway is only enforcing if it is the only way in.
* Terminate TLS in Caddy/nginx in front of `:8080`; keep the dashboard/API on loopback.
* Set `QS_ENVIRONMENT=production`, a fresh `QS_JWT_SECRET`, and rotate the bootstrap administrator;
  do not run `scripts/dev/bootstrap.sh` on a server — it seeds the demo accounts and prints
  development credentials.
* `chmod 600 var/master.key var/jwt_secret.key`, back the master key up off-box, and keep it out
  of the container image.
* Ship `/api/audit` to append-only storage (S3 object lock) and keep backups on WORM media — that
  is the fix for residual risk R7, the audit chain not being externally anchored.
* Run the stack as a non-root systemd unit with `/data` as the only writable path, and forward
  `/api/alerts` to your SIEM.

## Tests

```bash
.venv/bin/python -m pytest -q          # 141 tests, all passing
scripts/test/run_tests.sh --with-demo  # tests + dashboard build + e2e demo, writes var/test_report.txt
```

| Suite | Tests | Focus |
| --- | --- | --- |
| `tests/unit` | 46 | FIPS 203/204 vectors and sizes, policy engine, detection rules, DataGuard, RecoveryGuard, agent modules |
| `tests/integration` | 58 | identity, devices, access decisions, files, gateway enforcement, agent APIs, recovery approval, API surface |
| `tests/security` | 26 | tampered JWTs, forged/replayed gateway signatures, default deny, privilege escalation, ciphertext tampering, revoked keys, nonce replay, audit tamper detection, session↔device binding, device proof-of-possession |
| `tests/performance` | 5 | documented latency budget (TD-04) |
| `tests/recovery` | 6 | backup tamper detection, manifest signature, wrong KEK, restore refusal, read-only storage |
| `tests/performance` | 5 | budgets; measured on the development container: ML-KEM-768 encap+decap p95 **0.27 ms**, ML-DSA-65 sign+verify p95 **0.80 ms**, AES-256-GCM **430 MiB/s**, policy evaluation p95 **0.008 ms**, anomaly scoring **5.5 ms** |

Performance budgets are regression guards, not production SLOs: they are measured on SQLite in a
single container and will differ on real hardware.

## Deployment

* **Migrations** — `scripts/dev/migrate.sh` (Alembic). The control plane applies them at start-up
  when `QS_RUN_MIGRATIONS=true`; local development and tests use `create_all()` on the same metadata.
* **Containers** — `deploy/docker/docker-compose.yml`: PostgreSQL 16, control plane (with the built
  dashboard), gateway, demo upstream, optional server agent. See `deploy/docker/README.md`.
  Validated statically, not executed in this environment (no Docker CLI available).
* **CI** — `.github/workflows/ci.yml`: Python tests, migration upgrade/check/downgrade, dashboard
  typecheck + build, the 22-step demo against a live stack, and compose validation.

## Security model and limitations

Implemented and testable:

* ML-KEM-768/1024 and ML-DSA-65/87 come from the maintained `cryptography` library — no home-grown
  PQ primitives. Bulk data always uses AES-256-GCM; ML-KEM only wraps keys. A hybrid
  `X25519 + ML-KEM-768` key type is offered and documented as belt-and-braces, not as validated.
* Gateway → control-plane calls are HMAC-SHA256 signed over
  `timestamp · method · path · nonce · sha256(body)` with a replay cache and a ±300 s window.
* The gateway fails closed (`503`) when it cannot obtain a decision.
* Device identity is bound to the session: a session only inherits the trust of the device recorded
  at login, the request header cannot name a different device, and login refuses a device enrolled
  to another account (`tests/security/test_device_binding.py`).
* A device whose private key never left it must **prove possession** before it gets a session:
  `POST /api/auth/device-challenge` issues a single-use nonce, the device signs it with its ML-DSA
  key, and `POST /api/auth/login` verifies the signature and consumes it (`tests/security/test_device_proof.py`).
  Devices created with `generate_server_key=true` are the development software-key mode — the
  control plane generated and still wraps that key, so a password is all they can present.
* Private key material is wrapped with a master key held outside the database.
* Audit entries chain `prev_hash → entry_hash`; modifying, deleting or reordering an entry is
  detectable via `/api/audit/verify`.

Not claimed:

* No "unhackable", "military-grade" or ransomware-proof claims. Backups are encrypted, signed and
  read-only on disk, but the storage is **not WORM** and a compromised host with root can delete it.
* Anomaly scores are advisory signals for analysts, deliberately capped in risk contribution and
  never treated as proof of compromise.
* TPM2 quotes are not cryptographically validated in this build.
* The dashboard is served over plain HTTP locally; TLS termination belongs to your ingress.
* Responses carry `Content-Security-Policy: frame-ancestors 'self' https://*.e2b.app https://*.e2b.dev`
  so the hosted preview can embed the console. For a real deployment set
  `QS_FRAME_ANCESTORS="'none'"` (and optionally `QS_FRAME_OPTIONS=DENY`).
* SLH-DSA (FIPS 205) is unavailable in the pinned crypto build and is reported as such.

## Repository layout

```
apps/control-api            FastAPI control plane (identity, access, data, detection, recovery, audit)
apps/admin-dashboard        React + TypeScript + Vite operations console
apps/demo-protected-app     small upstream service used to demonstrate enforcement
components/gateway          enforcing reverse proxy + signed control-plane client
components/server-agent     Linux agent (heartbeats, FIM, inventory, process view, update verification)
components/dataguard        file envelope encryption, manifests, verification
components/threatguard      detection rules, anomaly analytics, malware scanning
components/recoveryguard    encrypted/signed backups, verification, restore, drills
packages/crypto-adapters    PQC/AEAD adapters over `cryptography` (+ known-answer tests)
packages/shared-schemas     Pydantic schemas shared by API, gateway and agent
packages/policy-models      policy model + evaluation engine
apps/control-api/migrations Alembic migrations
tests/{unit,integration,security,recovery,performance}
deploy/docker               Dockerfiles and compose deployment
scripts/{dev,test,demo}     developer scripts and the e2e demo
.github/workflows           CI
```

## Documentation

Design documents, diagrams, research reports and the captured run evidence live in **Google Drive**, not in
this repository — the repo stays code plus this README:

```
QuantShield Documentation — v0.9.0   https://drive.google.com/drive/folders/1RChYalwMSoVdhVG4VOHloO2UIrbK4KIF
├── 00_START_HERE_Documentation_Index.pdf   what is inside, where to start, what is not proven
├── 01_PROJECT_DIAGRAMS/   ten figures, each as SVG, PNG (2x) and Mermaid source
├── 02_TECHNICAL_DOCUMENTS/ TD-01 architecture · TD-02 security model · TD-03 cryptography
│                           TD-04 runbook · TD-05 API · TD-06 verification (PDF + Markdown)
├── 03_RESEARCH_REPORTS/   RR-01 PQ readiness · RR-02 harvest-now · RR-03 architecture options
│                           RR-04 anomaly detection · RR-05 compliance mapping (PDF + Markdown)
├── 04_RAW_MATERIAL/       test log, demo report, migration log, OpenAPI dump, environment, MANIFEST
└── 05_ARCHIVE_PRIOR_PACKAGE/  the earlier report package, preserved unchanged
```

The folder is shared per person, not published. Diagrams are generated from declarative layouts and the PDFs
are rendered from Markdown, so the whole set can be regenerated after a code change instead of drifting.

## Licence

Apache-2.0.
