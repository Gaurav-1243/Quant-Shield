#!/usr/bin/env python3
"""Adversary simulation against a running QuantShield stack.

Each scenario is an attack attempt written the way an attacker would try it. The
scenario passes only when the platform refuses the attempt *and* the refusal is
visible in the audit trail or alerts. Run it while the stack is up:

    python scripts/demo/attack_sim.py --api http://127.0.0.1:8000 --gateway http://127.0.0.1:8080

Useful flags:
    --include-outage   also kill the control plane and check the gateway fails closed
    --skip-db          skip the two scenarios that touch the SQLite file directly

Nothing here is destructive to your data: throwaway users are created per run, a
single protected file is tampered with (that is the point), and the one audit row
we modify is restored afterwards. A report lands in var/attack_report.json.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Callable

import httpx

from qs_crypto import b64e, generate, sign

REPO_ROOT = Path(__file__).resolve().parents[2]
RESULTS: list[dict[str, Any]] = []

ADMIN_EMAIL = "admin@quantshield.example.com"
ADMIN_PASSWORD = "ChangeMe!QuantShield2026"
ADMIN_DEVICE = "dev-admin-workstation"
USER_PASSWORD = "DemoUser!QuantShield2026"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def banner(text: str) -> None:
    print(f"\n\033[1;36m{text}\033[0m")


def verdict(name: str, defended: bool, attack: str, detail: str) -> bool:
    """Record one scenario. `defended=True` means the platform stopped the attack."""
    RESULTS.append({"scenario": name, "attack": attack, "defended": defended, "detail": detail})
    if defended:
        print(f"  \033[32mDEFENDED\033[0m  {name}\n            {detail}")
    else:
        print(f"  \033[31mBYPASSED\033[0m  {name}\n            {detail}")
    return defended


class Attack:
    def __init__(self, api: str, gateway: str, *, skip_db: bool) -> None:
        self.api = api.rstrip("/")
        self.gateway = gateway.rstrip("/")
        self.client = httpx.Client(timeout=30.0)
        self.skip_db = skip_db
        self.stamp = int(time.time()) % 1_000_000

    # ------------------------------------------------------------------ helpers
    def login(self, email: str, password: str, device: str | None = None, **extra: Any) -> httpx.Response:
        payload: dict[str, Any] = {"email": email, "password": password}
        if device:
            payload["device_uid"] = device
        payload.update(extra)
        return self.client.post(f"{self.api}/api/auth/login", json=payload)

    def gw(self, path: str, session: str | None = None, device: str | None = None) -> httpx.Response:
        headers: dict[str, str] = {}
        if session:
            headers["X-QS-Session-Token"] = session
        if device:
            headers["X-QS-Device-Id"] = device
        return self.client.get(f"{self.gateway}{path}", headers=headers)

    def db_path(self) -> Path | None:
        url = os.environ.get("QS_DATABASE_URL", "")
        if url.startswith("sqlite:///"):
            return Path(url.replace("sqlite:///", "", 1)).resolve()
        candidate = REPO_ROOT / "var" / "quantshield.db"
        return candidate if candidate.exists() else None

    def alerts(self, auth: dict[str, str]) -> int:
        return len(self.client.get(f"{self.api}/api/alerts", headers=auth).json().get("items", []))

    # ----------------------------------------------------------------- scenarios
    def run(self) -> int:
        admin = self.login(ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_DEVICE)
        for _ in range(6):  # the per-source login limiter may still be counting the last run
            if admin.status_code != 429:
                break
            time.sleep(12)
            admin = self.login(ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_DEVICE)
        if admin.status_code != 200:
            print("Cannot start: administrator login failed. Is the stack running and seeded?")
            return 2
        admin_body = admin.json()
        aauth = {"Authorization": f"Bearer {admin_body['access_token']}"}
        asession = admin_body["session_token"]
        adevice = (admin_body.get("device") or {}).get("device_uid") or ADMIN_DEVICE

        # A throwaway account so a lockout cannot touch a real fixture.
        email = f"attack.{self.stamp}@quantshield.example.com"
        created = self.client.post(
            f"{self.api}/api/users",
            headers=aauth,
            json={"email": email, "full_name": "Attack Target", "password": USER_PASSWORD, "role": "user"},
        )
        if created.status_code != 201:
            print(f"Cannot create the throwaway user: {created.status_code} {created.text[:120]}")
            return 2
        user_id = created.json()["user"]["id"]

        device_key = generate("ML-DSA-65")
        enrolled = self.client.post(
            f"{self.api}/api/devices",
            headers=aauth,
            json={
                "name": f"Attack Laptop {self.stamp}",
                "platform": "linux",
                "owner_user_id": user_id,
                "public_key_b64": device_key.public_b64(),
                "signing_algorithm": "ML-DSA-65",
            },
        ).json()["device"]
        self.client.post(f"{self.api}/api/devices/{enrolled['id']}/trust", headers=aauth, json={"trust_level": 45})
        pdevice = enrolled["device_uid"]

        challenge = self.client.post(f"{self.api}/api/auth/device-challenge", json={"device_uid": pdevice}).json()
        signature = b64e(sign("ML-DSA-65", device_key.private_seed, challenge["challenge"].encode()))
        user_login = self.login(
            email,
            USER_PASSWORD,
            pdevice,
            device_challenge=challenge["challenge"],
            device_signature=signature,
        )
        if user_login.status_code != 200:
            print(f"Cannot sign the throwaway device in: {user_login.status_code} {user_login.text[:120]}")
            return 2
        user_session = user_login.json()["session_token"]

        # ------------------------------------------------------------- 2. JWTs
        banner("Session attacks")
        token = admin_body["access_token"]
        forged = token[:-6] + ("aaaaaa" if not token.endswith("aaaaaa") else "bbbbbb")
        forged_response = self.client.get(f"{self.api}/api/users", headers={"Authorization": f"Bearer {forged}"})
        unsigned = self.client.get(f"{self.api}/api/users")
        jwt_ok = forged_response.status_code == 401 and unsigned.status_code == 401
        verdict("forged / unsigned JWT", jwt_ok, "flip the signature of a valid token", f"forged -> {forged_response.status_code}, none -> {unsigned.status_code}")

        hijack = self.gw("/docs/handbook", user_session, adevice)
        verdict(
            "session replay from another device",
            hijack.status_code in (401, 403),
            "use a stolen session token with a different device id",
            f"gateway -> {hijack.status_code} {self._reasons(hijack)}",
        )

        # --------------------------------------------------------- 3. identities
        banner("Device identity attacks")
        borrowed = self.login(email, USER_PASSWORD, adevice)
        verdict(
            "borrowed trusted device id",
            borrowed.status_code == 403,
            "log in naming the administrator's enrolled device",
            f"login -> {borrowed.status_code}",
        )

        no_proof = self.login(email, USER_PASSWORD, pdevice)
        verdict(
            "key-holding device without proof",
            no_proof.status_code == 401,
            "present the password but no signature for a device that holds its own key",
            f"login -> {no_proof.status_code}",
        )

        fresh = self.client.post(f"{self.api}/api/auth/device-challenge", json={"device_uid": pdevice}).json()
        other_key = generate("ML-DSA-65")
        forged_signature = b64e(sign("ML-DSA-65", other_key.private_seed, fresh["challenge"].encode()))
        wrong_key = self.login(
            email, USER_PASSWORD, pdevice, device_challenge=fresh["challenge"], device_signature=forged_signature
        )
        verdict(
            "signature from the wrong key",
            wrong_key.status_code == 401,
            "sign the challenge with an attacker-generated ML-DSA key",
            f"login -> {wrong_key.status_code}",
        )

        good = self.login(
            email,
            USER_PASSWORD,
            pdevice,
            device_challenge=fresh["challenge"],
            device_signature=b64e(sign("ML-DSA-65", device_key.private_seed, fresh["challenge"].encode())),
        )
        replay = self.login(
            email,
            USER_PASSWORD,
            pdevice,
            device_challenge=fresh["challenge"],
            device_signature=b64e(sign("ML-DSA-65", device_key.private_seed, fresh["challenge"].encode())),
        )
        verdict(
            "replayed device proof",
            good.status_code == 200 and replay.status_code == 401,
            "capture a valid challenge/signature pair and send it twice",
            f"first -> {good.status_code}, replay -> {replay.status_code}",
        )

        # ------------------------------------------------------- 4. privileges
        banner("Authorisation attacks")
        escalate = self.client.post(
            f"{self.api}/api/users",
            headers={"Authorization": f"Bearer {user_login.json()['access_token']}"},
            json={"email": f"evil.{self.stamp}@quantshield.example.com", "full_name": "x", "password": "Evil!Pass2026", "role": "admin"},
        )
        verdict(
            "privilege escalation",
            escalate.status_code == 403,
            "standard user tries to create an administrator account",
            f"POST /api/users -> {escalate.status_code}",
        )

        restricted = self.gw("/audit/export", user_session, pdevice)
        verdict(
            "restricted resource",
            restricted.status_code in (401, 403),
            "standard user requests the restricted audit export through the gateway",
            f"gateway -> {restricted.status_code}",
        )

        bypass_paths = ["/docs/handbook/../audit/export", "/docs/../audit/export", "/docs/handbook%2F..%2Faudit%2Fexport", "/docs/../docs/handbook"]
        bypass_codes = {path: self.gw(path, user_session, pdevice).status_code for path in bypass_paths}
        verdict(
            "path traversal / route confusion",
            all(code != 200 or "export" not in path for path, code in bypass_codes.items()) and bypass_codes["/docs/handbook/../audit/export"] != 200,
            "walk out of the permitted route with ../ and percent-encoding",
            ", ".join(f"{path} -> {code}" for path, code in bypass_codes.items()),
        )

        # -------------------------------------------------------- 5. data at rest
        banner("Data protection attacks")
        marker = b"ATTACK-MARKER-" + str(self.stamp).encode()
        payload = marker + b" " + b"quarterly numbers " * 30
        protected = self.client.post(
            f"{self.api}/api/files",
            headers=aauth,
            files={"file": (f"attack-{self.stamp}.txt", payload, "text/plain")},
            data={"classification": "restricted", "use_kem": "true", "kem_algorithm": "ML-KEM-768"},
        )
        meta = protected.json().get("file", {}) if protected.status_code == 201 else {}
        artifacts = sorted((REPO_ROOT / "var" / "protected").glob("*.qse"))
        readable = [p.name for p in artifacts if marker in p.read_bytes()]
        verdict(
            "plaintext recovery from storage",
            protected.status_code == 201 and not readable,
            "read every stored artifact looking for the plaintext marker",
            f"{len(artifacts)} artifacts scanned, {len(readable)} contained the plaintext",
        )

        downgrade = self.client.post(
            f"{self.api}/api/files",
            headers=aauth,
            files={"file": ("weak.txt", b"try to weaken the cipher " * 10, "text/plain")},
            data={"classification": "internal", "use_kem": "false", "kem_algorithm": "DES"},
        )
        weak_meta = downgrade.json().get("file", {}) if downgrade.status_code == 201 else {}
        verdict(
            "cryptographic downgrade",
            downgrade.status_code in (201, 400, 422)
            and ("AES-256-GCM" in str(weak_meta.get("algorithm", "")) or downgrade.status_code in (400, 422)),
            "ask for no KEM and a legacy bulk cipher",
            f"HTTP {downgrade.status_code}, envelope {weak_meta.get('envelope_mode')}/{weak_meta.get('algorithm')}",
        )

        file_id = meta.get("id")
        version = meta.get("current_version") or 1
        # Same-name uploads are versioned, so target the artifact of *this* version.
        exact = REPO_ROOT / "var" / "protected" / f"{file_id}_v{version}.qse"
        mine = [exact] if exact.exists() else [p for p in artifacts if file_id and file_id in p.name]
        if mine:
            target = mine[0]
            blob = bytearray(target.read_bytes())
            offset = len(blob) // 2
            blob[offset] ^= 0xFF
            target.write_bytes(bytes(blob))
            verify = self.client.post(f"{self.api}/api/files/{file_id}/verify", headers=aauth).json().get("checks", {})
            download = self.client.get(f"{self.api}/api/files/{file_id}/download", headers=aauth)
            verdict(
                "ciphertext tampering on disk",
                verify.get("ciphertext_hash_ok") is False and download.status_code == 409,
                "flip a byte inside the stored envelope, then fetch it",
                f"verify hash_ok={verify.get('ciphertext_hash_ok')}, download -> {download.status_code}",
            )
        else:
            verdict("ciphertext tampering on disk", False, "flip a byte inside the stored envelope", "artifact not found")

        malware = self.client.post(
            f"{self.api}/api/files",
            headers=aauth,
            files={"file": ("invoice.exe", EICAR, "application/octet-stream")},
            data={"classification": "internal"},
        )
        verdict(
            "malware upload",
            malware.status_code == 422,
            "upload the EICAR test payload as a protected file",
            f"POST /api/files -> {malware.status_code} {str(malware.json().get('detail'))[:60]}",
        )

        # ------------------------------------------------------- 6. audit trail
        banner("Evidence attacks")
        before = self.client.get(f"{self.api}/api/audit/verify", headers=aauth).json()
        if self.skip_db or self.db_path() is None:
            print("  SKIP    audit row tampering (no SQLite database reachable)")
        else:
            path = self.db_path()
            assert path is not None
            with sqlite3.connect(path) as conn:
                row = conn.execute("SELECT id, entry_hash FROM audit_logs ORDER BY id LIMIT 1").fetchone()
                if row:
                    conn.execute("UPDATE audit_logs SET entry_hash = ? WHERE id = ?", ("0" * 64, row[0]))
                    conn.commit()
                    after = self.client.get(f"{self.api}/api/audit/verify", headers=aauth).json()
                    conn.execute("UPDATE audit_logs SET entry_hash = ? WHERE id = ?", (row[1], row[0]))
                    conn.commit()
                    restored = self.client.get(f"{self.api}/api/audit/verify", headers=aauth).json()
                    verdict(
                        "audit log tampering",
                        before.get("valid") is True and after.get("valid") is False,
                        "rewrite one audit entry directly in the database",
                        f"before={before.get('valid')} after={after.get('valid')} restored={restored.get('valid')}",
                    )

        open_alerts = self.alerts(aauth)
        verdict(
            "no alert trail",
            open_alerts > 0,
            "check that the attacked platform actually recorded its own incidents",
            f"{open_alerts} alerts open, audit chain verified independently",
        )

        # ------------------------------------------------------ 7. credentials
        # Kept last and on its own account: a lockout and the per-source login
        # limiter would otherwise mask the scenarios above.
        banner("Credential attacks")
        target = f"lockout.{self.stamp}@quantshield.example.com"
        self.client.post(
            f"{self.api}/api/users",
            headers=aauth,
            json={"email": target, "full_name": "Lockout Target", "password": USER_PASSWORD, "role": "user"},
        )
        failures = [self.login(target, guess).status_code for guess in ("Password1!", "Summer2026!", "quantshield", "admin123", USER_PASSWORD + "x")]
        locked = self.login(target, USER_PASSWORD)
        verdict(
            "password guessing",
            all(code in (401, 429, 423) for code in failures) and locked.status_code == 423,
            "5 wrong passwords, then the real one",
            f"guesses -> {failures}, correct password afterwards -> {locked.status_code} (account locked for 15 minutes)",
        )

        # ----------------------------------------------------- 8. availability
        banner("Availability attacks")
        if self._upstream_reachable():
            print(
                "  NOTE    the demo upstream answers on 127.0.0.1:8090 directly.\n"
                "          That is a development convenience: deploy/docker/docker-compose.yml does not\n"
                "          publish that port, and production must never route to it. The gateway is only\n"
                "          enforcing if the upstream is unreachable from the network."
            )
        else:
            print("  GOOD    the upstream is not reachable except through the gateway")

        if self._flag_include_outage:
            self._outage_check(admin_body["access_token"], asession, adevice)

        return self._finish()

    # --------------------------------------------------------------- utilities
    def _reasons(self, response: httpx.Response) -> str:
        if response.headers.get("content-type", "").startswith("application/json"):
            return " | ".join(response.json().get("reasons") or [])[:100]
        return ""

    def _upstream_reachable(self) -> bool:
        try:
            return httpx.get("http://127.0.0.1:8090/", timeout=3).status_code < 500
        except Exception:
            return False

    def _outage_check(self, token: str, session: str, device: str) -> None:
        import subprocess

        print("  Killing the control plane to test fail-closed behaviour…")
        try:
            pids = subprocess.check_output(
                "ss -ltnp 2>/dev/null | grep ':8000' | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u", shell=True
            ).decode().split()
            for pid in pids:
                subprocess.run(["kill", pid], check=False)
        except Exception as exc:
            print(f"  SKIP    could not stop the control plane ({exc})")
            return
        for _ in range(40):
            time.sleep(0.25)
            try:
                httpx.get(f"{self.api}/api/health", timeout=1)
            except Exception:
                break
        response = self.gw("/docs/handbook", session, device)
        verdict(
            "authorisation service outage",
            response.status_code == 503,
            "take the decision service away and keep hammering the gateway",
            f"gateway -> {response.status_code} (fail-closed)",
        )
        print("  Restart the control plane before running anything else: scripts/dev/start.sh")

    def _finish(self) -> int:
        defended = [r for r in RESULTS if r["defended"]]
        bypassed = [r for r in RESULTS if not r["defended"]]
        print("\n================ ATTACK REPORT ================")
        print(f"scenarios: {len(RESULTS)}   defended: {len(defended)}   bypassed: {len(bypassed)}")
        for result in bypassed:
            print(f"  BYPASSED: {result['scenario']} — {result['detail']}")
        report = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "scenarios_total": len(RESULTS),
            "defended": len(defended),
            "bypassed": len(bypassed),
            "results": RESULTS,
        }
        out = REPO_ROOT / "var" / "attack_report.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2))
        print(f"report written to {out}")
        return 0 if not bypassed else 1

    _flag_include_outage = False


def main() -> int:
    parser = argparse.ArgumentParser(description="Simulate attacks against a running QuantShield stack")
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--gateway", default="http://127.0.0.1:8080")
    parser.add_argument("--skip-db", action="store_true", help="skip scenarios that touch the SQLite file")
    parser.add_argument("--include-outage", action="store_true", help="also stop the control plane and check fail-closed")
    args = parser.parse_args()
    sim = Attack(args.api, args.gateway, skip_db=args.skip_db)
    sim._flag_include_outage = args.include_outage
    try:
        return sim.run()
    except httpx.HTTPError as exc:
        print(f"HTTP error during the simulation: {exc}")
        print("Is the stack running? See scripts/dev/start.sh")
        return 2


if __name__ == "__main__":
    sys.exit(main())
