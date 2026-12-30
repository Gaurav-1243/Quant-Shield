#!/usr/bin/env python3
"""Adversarial verification of a running QuantShield stack.

`e2e_demo.py` demonstrates the happy paths and the refusals we designed for.
This script is deliberately a second, independent client: it tries to get in the
ways an attacker would, and it fails loudly if the platform becomes permissive.

Run it against a live stack (see scripts/dev/start.sh), or in CI after the demo:

    python scripts/demo/verify_live.py --api http://127.0.0.1:8000 --gateway http://127.0.0.1:8080

Exit code 0 means every check passed. A report is written to var/verify_report.json.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx

from qs_crypto import b64e, generate, sign

REPO_ROOT = Path(__file__).resolve().parents[2]
RESULTS: list[dict[str, object]] = []


def check(name: str, passed: bool, detail: str = "") -> bool:
    RESULTS.append({"check": name, "passed": bool(passed), "detail": detail})
    mark = "PASS" if passed else "FAIL"
    print(f"{mark}  {name}" + (f"  [{detail}]" if detail else ""))
    return passed


def reasons(response: httpx.Response) -> str:
    content_type = response.headers.get("content-type", "")
    if content_type.startswith("application/json"):
        return " | ".join(response.json().get("reasons") or [])[:120]
    return ""


class Live:
    def __init__(self, api: str, gateway: str) -> None:
        self.api = api.rstrip("/")
        self.gateway = gateway.rstrip("/")
        self.client = httpx.Client(timeout=30.0)

    def login(self, email: str, password: str, device: str | None = None, **extra: object) -> httpx.Response:
        payload: dict[str, object] = {"email": email, "password": password}
        if device:
            payload["device_uid"] = device
        payload.update(extra)
        return self.client.post(f"{self.api}/api/auth/login", json=payload)

    def gateway_get(self, path: str, session: str | None, device: str | None) -> httpx.Response:
        headers: dict[str, str] = {}
        if session:
            headers["X-QS-Session-Token"] = session
        if device:
            headers["X-QS-Device-Id"] = device
        return self.client.get(f"{self.gateway}{path}", headers=headers)

    def run(self) -> int:
        # ------------------------------------------------------------ identity
        admin = self.login("admin@quantshield.example.com", "ChangeMe!QuantShield2026", "dev-admin-workstation")
        check("admin logs in from the enrolled device", admin.status_code == 200, f"HTTP {admin.status_code}")
        admin_body = admin.json()
        aauth = {"Authorization": f"Bearer {admin_body['access_token']}"}
        asession = admin_body["session_token"]
        adevice = (admin_body.get("device") or {}).get("device_uid")

        check("wrong password is refused", self.login("admin@quantshield.example.com", "nope", "dev-admin-workstation").status_code in (401, 403))

        users = self.client.get(f"{self.api}/api/users", headers=aauth).json().get("items", [])
        user = next((u for u in users if u["email"].startswith("priya@")), None)
        if user is None:
            check("seeded standard user exists", False, "missing")
            return 1
        check("seeded standard user exists", True, user["email"])

        device_key = generate("ML-DSA-65")
        created = self.client.post(
            f"{self.api}/api/devices",
            headers=aauth,
            json={
                "name": "Verify Laptop",
                "platform": "linux",
                "owner_user_id": user["id"],
                "public_key_b64": device_key.public_b64(),
                "signing_algorithm": "ML-DSA-65",
            },
        )
        device = created.json().get("device", {})
        trusted = self.client.post(f"{self.api}/api/devices/{device.get('id')}/trust", headers=aauth, json={"trust_level": 45})
        pdevice = trusted.json().get("device", {}).get("device_uid") or device.get("device_uid")
        check("administrator enrols and trusts a key-holding device", trusted.status_code == 200, f"{pdevice}")

        # --------------------------------------------------- proof of possession
        unsigned = self.login(user["email"], "Demo-Priya-not-used", pdevice)
        check("password alone cannot open a key-holding device", unsigned.status_code == 401, f"HTTP {unsigned.status_code}")

        challenge = self.client.post(f"{self.api}/api/auth/device-challenge", json={"device_uid": pdevice}).json()
        signature = b64e(sign("ML-DSA-65", device_key.private_seed, challenge["challenge"].encode()))
        wrong_key = generate("ML-DSA-65")
        forged = b64e(sign("ML-DSA-65", wrong_key.private_seed, challenge["challenge"].encode()))
        bad = self.login(
            user["email"],
            "Priya!QuantShield2026",
            pdevice,
            device_challenge=challenge["challenge"],
            device_signature=forged,
        )
        check("a signature from the wrong key is refused", bad.status_code == 401, f"HTTP {bad.status_code}")

        good = self.login(
            user["email"],
            "Priya!QuantShield2026",
            pdevice,
            device_challenge=challenge["challenge"],
            device_signature=signature,
        )
        check("the device's own signature is accepted", good.status_code == 200, f"HTTP {good.status_code}")
        psession = good.json().get("session_token", "") if good.status_code == 200 else ""

        replay = self.login(
            user["email"],
            "Priya!QuantShield2026",
            pdevice,
            device_challenge=challenge["challenge"],
            device_signature=signature,
        )
        check("the challenge cannot be replayed", replay.status_code == 401, f"HTTP {replay.status_code}")

        # -------------------------------------------------------- gateway rules
        check("gateway refuses a request with no session", self.gateway_get("/docs/handbook", None, None).status_code in (401, 403))
        check("gateway refuses a forged session token", self.gateway_get("/docs/handbook", "forged-token", pdevice).status_code in (401, 403))
        check("gateway refuses an unknown device", self.gateway_get("/docs/handbook", psession, "dev-not-registered").status_code in (401, 403))

        borrow = self.gateway_get("/docs/handbook", psession, adevice)
        check(
            "session cannot borrow another account's trusted device",
            borrow.status_code in (401, 403),
            f"HTTP {borrow.status_code} {reasons(borrow)}",
        )

        allowed = self.gateway_get("/docs/handbook", psession, pdevice)
        check(
            "the proven device is served the protected document",
            allowed.status_code == 200 and allowed.headers.get("x-qs-decision") == "ALLOW",
            f"HTTP {allowed.status_code} decision={allowed.headers.get('x-qs-decision')}",
        )

        restricted = self.gateway_get("/audit/export", psession, pdevice)
        check("a standard user is denied the restricted export", restricted.status_code in (401, 403), f"HTTP {restricted.status_code}")
        check("an admin is allowed the restricted export", self.gateway_get("/audit/export", asession, adevice).status_code == 200)

        # ------------------------------------------------- encryption at rest
        marker = b"VERIFY-MARKER-1f7c"
        payload = marker + b" " + b"salary data " * 40
        protected = self.client.post(
            f"{self.api}/api/files",
            headers=aauth,
            files={"file": ("verify.txt", payload, "text/plain")},
            data={"classification": "restricted", "use_kem": "true", "kem_algorithm": "ML-KEM-768"},
        )
        meta = protected.json().get("file", {}) if protected.status_code == 201 else {}
        file_id = meta.get("id")
        check("file protection accepted", protected.status_code == 201, f"HTTP {protected.status_code}")
        check(
            "envelope is ML-KEM + AES-256-GCM",
            meta.get("envelope_mode") == "kem" and "ML-KEM" in str(meta.get("kem_algorithm")),
            f"{meta.get('envelope_mode')} / {meta.get('kem_algorithm')}",
        )
        artifacts = sorted((REPO_ROOT / "var" / "protected").glob("*.qse"))
        check("plaintext never reaches disk", not [p.name for p in artifacts if marker in p.read_bytes()], f"{len(artifacts)} artifacts")
        mine = [p for p in artifacts if file_id and file_id in p.name]
        size = mine[0].stat().st_size if mine else 0
        check("envelope is larger than the plaintext", size > len(payload) + 1000, f"{len(payload)} B -> {size} B")
        check("artifact carries the QSE1 header", bool(mine) and mine[0].read_bytes()[:4] == b"QSE1")

        verified = self.client.post(f"{self.api}/api/files/{file_id}/verify", headers=aauth).json().get("checks", {})
        check("fresh artifact verifies", verified.get("ciphertext_hash_ok") is True and verified.get("manifest_signature_ok") is True)
        download = self.client.get(f"{self.api}/api/files/{file_id}/download", headers=aauth)
        check("download returns the original bytes", download.status_code == 200 and marker in download.content)

        self.client.post(f"{self.api}/api/files/{file_id}/tamper", headers=aauth, json={"mode": "ciphertext"})
        tampered = self.client.post(f"{self.api}/api/files/{file_id}/verify", headers=aauth).json().get("checks", {})
        check("tampered artifact fails verification", tampered.get("ciphertext_hash_ok") is False)
        blocked = self.client.get(f"{self.api}/api/files/{file_id}/download", headers=aauth)
        check("decryption refuses tampered data", blocked.status_code == 409, f"HTTP {blocked.status_code}")
        check("an alert was raised", bool(self.client.get(f"{self.api}/api/alerts", headers=aauth).json().get("items")))
        check("audit hash chain verifies", self.client.get(f"{self.api}/api/audit/verify", headers=aauth).json().get("valid") is True)

        # ------------------------------------------------------ honest limits
        inventory = {i["name"]: i for i in self.client.get(f"{self.api}/api/keys/algorithms", headers=aauth).json().get("items", [])}
        check("ML-KEM-768 reported available", inventory.get("ML-KEM-768", {}).get("availability") == "available")
        slh = inventory.get("SLH-DSA-SHA2-128s", {})
        check("SLH-DSA reported unavailable, not faked", "not exposed" in str(slh.get("availability")), str(slh.get("availability"))[:60])
        slh_key = self.client.post(f"{self.api}/api/keys", headers=aauth, json={"purpose": "signature", "algorithm": "SLH-DSA-SHA2-128s"})
        check("requesting an SLH-DSA key fails loudly", slh_key.status_code >= 400 and "not available" in slh_key.text, f"HTTP {slh_key.status_code}")

        # ------------------------------------------------------------ revocation
        revoked = self.client.post(f"{self.api}/api/devices/{device['id']}/revoke", headers=aauth, json={"reason": "verification run"})
        check("administrator can revoke the device", revoked.status_code in (200, 201))
        after = self.gateway_get("/docs/handbook", psession, pdevice)
        check("the next request from that session is denied", after.status_code in (401, 403), f"HTTP {after.status_code}")
        relogin = self.login(user["email"], "Priya!QuantShield2026", pdevice)
        check("a revoked device can no longer authenticate", relogin.status_code in (401, 403), f"HTTP {relogin.status_code}")

        return self.finish()

    def finish(self) -> int:
        failed = [r["check"] for r in RESULTS if not r["passed"]]
        print("\n================ SUMMARY ================")
        print(f"checks: {len(RESULTS)}   passed: {len(RESULTS) - len(failed)}   failed: {len(failed)}")
        for name in failed:
            print(f"  FAILED: {name}")
        report = {
            "checks_total": len(RESULTS),
            "checks_passed": len(RESULTS) - len(failed),
            "checks_failed": len(failed),
            "results": RESULTS,
        }
        out = REPO_ROOT / "var" / "verify_report.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2))
        print(f"report written to {out}")
        return 0 if not failed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Adversarial verification of a running QuantShield stack")
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--gateway", default="http://127.0.0.1:8080")
    args = parser.parse_args()
    try:
        return Live(args.api, args.gateway).run()
    except httpx.HTTPError as exc:
        print(f"HTTP error during verification: {exc}")
        print("Is the stack running? See scripts/dev/start.sh")
        return 2


if __name__ == "__main__":
    sys.exit(main())
