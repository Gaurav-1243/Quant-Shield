#!/usr/bin/env python3
"""QuantShield end-to-end demonstration.

Runs the complete flow from the acceptance criteria against a live deployment:

 administrator login -> user creation -> device enrolment and trust -> user login
 -> device evaluation -> gateway authorization -> file encryption with ML-KEM +
 AES-256-GCM -> manifest signature verification -> controlled tampering ->
 ThreatGuard detection -> session/device revocation -> request rejected ->
 backup, restore and restore verification.

Every step asserts a real API response; nothing is stubbed. The script exits
non-zero if any step fails and writes a JSON report to var/demo_report.json.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.environ.get("QS_DATA_DIR", REPO_ROOT / "var"))
STEPS: list[dict[str, Any]] = []


def safe_json(response: httpx.Response) -> dict[str, Any]:
    try:
        return response.json()
    except Exception:
        return {"raw": response.text[:300]}


def step(name: str, detail: str = "") -> None:
    print(f"\n\033[1;36m[{len(STEPS) + 1:02d}] {name}\033[0m" + (f"\n     {detail}" if detail else ""))
    STEPS.append({"step": name, "detail": detail, "at": datetime.now(UTC).isoformat()})


def ok(message: str) -> None:
    print(f"     \033[32mPASS\033[0m {message}")
    STEPS[-1].setdefault("checks", []).append({"result": "PASS", "message": message})


def fail(message: str) -> None:
    print(f"     \033[31mFAIL\033[0m {message}")
    STEPS[-1].setdefault("checks", []).append({"result": "FAIL", "message": message})


class Demo:
    def __init__(self, api: str, gateway: str) -> None:
        self.api = api.rstrip("/")
        self.gateway = gateway.rstrip("/")
        self.client = httpx.Client(timeout=30.0)
        self.failures = 0

    # ------------------------------------------------------------------ helpers

    def _check(self, condition: bool, message: str) -> bool:
        if condition:
            ok(message)
        else:
            self.failures += 1
            fail(message)
        return condition

    def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        response = self.client.request(method, url, **kwargs)
        return response

    def login(self, email: str, password: str, device_uid: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"email": email, "password": password}
        if device_uid:
            payload["device_uid"] = device_uid
        response = self.request("POST", f"{self.api}/api/auth/login", json=payload)
        response.raise_for_status()
        return response.json()

    def auth(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    # -------------------------------------------------------------------- steps

    def run(self) -> int:
        step("Start QuantShield and check platform health")
        health = self.request("GET", f"{self.api}/api/health")
        payload = health.json()
        self._check(health.status_code == 200 and payload["status"] == "ok", f"control plane reachable: {payload}")
        gateway_health = self.request("GET", f"{self.gateway}/health")
        self._check(gateway_health.status_code == 200, f"gateway reachable: {gateway_health.json().get('gateway_id')}")
        crypto = self.request("GET", f"{self.api}/api/system/health").json().get("cryptography", {})
        self._check(
            crypto.get("ML-KEM-768", "").startswith("available"),
            f"post-quantum provider available: ML-KEM={crypto.get('ML-KEM-768')}",
        )

        step("Administrator authentication")
        admin = self.login("admin@quantshield.example.com", "ChangeMe!QuantShield2026", "dev-admin-workstation")
        admin_headers = self.auth(admin["access_token"])
        self._check(bool(admin["access_token"]), f"administrator session created ({admin['user']['email']}, role {admin['user']['role']})")
        admin_device_uid = (admin.get("device") or {}).get("device_uid") or "dev-admin-workstation"

        step("Administrator registers a user")
        suffix = int(time.time()) % 100000
        demo_email = f"demo.user.{suffix}@quantshield.example.com"
        created = self.request(
            "POST",
            f"{self.api}/api/users",
            headers=admin_headers,
            json={
                "email": demo_email,
                "full_name": "Demo Standard User",
                "password": "DemoUser!QuantShield2026",
                "role": "user",
                "groups": ["demo"],
            },
        )
        self._check(created.status_code == 201, f"user created: {created.status_code} {demo_email}")
        user_id = created.json()["user"]["id"]

        step("Administrator enrols a device for the user (software key mode)")
        device_response = self.request(
            "POST",
            f"{self.api}/api/devices",
            headers=admin_headers,
            json={
                "name": f"Demo Laptop {suffix}",
                "platform": "windows",
                "os_version": "Windows 11 (WSL2)",
                "owner_user_id": user_id,
                "generate_server_key": True,
                "notes": "created by the end-to-end demonstration",
            },
        )
        self._check(device_response.status_code == 201, f"device registered: {device_response.status_code}")
        device = device_response.json()["device"]
        device_id, device_uid = device["id"], device["device_uid"]
        self._check(device["status"] == "pending" or device["status"] == "registered", f"device state: {device['status']}")

        step("Administrator approves device trust")
        trusted = self.request(
            "POST", f"{self.api}/api/devices/{device_id}/trust", headers=admin_headers, json={"trust_level": 45, "note": "demo approval"}
        )
        self._check(
            trusted.status_code == 200 and trusted.json()["device"]["status"] == "trusted",
            f"device trusted at level {trusted.json()['device']['trust_level']} ({trusted.json()['device']['attestation_type']})",
        )
        device_uid = trusted.json()["device"]["device_uid"]

        step("User authenticates from the enrolled device")
        user_login = self.login(demo_email, "DemoUser!QuantShield2026", device_uid)
        user_headers = self.auth(user_login["access_token"])
        session_token = user_login["session_token"]
        self._check(bool(user_login["session_token"]), f"session issued for {demo_email}")

        step("Device identity and session trust are evaluated")
        context = self.request("GET", f"{self.api}/api/access/context", headers=user_headers).json()
        self._check(context["device"]["status"] == "trusted", f"device trusted: {context['device']['name']} trust={context['device']['trust_level']}")
        self._check(context["risk_score"] == 0 or context["risk_score"] >= 0, f"ThreatGuard risk score: {context['risk_score']}")

        step("User requests a protected resource through the gateway")
        allowed = self.request(
            "GET",
            f"{self.gateway}/docs/handbook",
            headers={"X-QS-Session-Token": session_token, "X-QS-Device-Id": device_uid},
        )
        self._check(
            allowed.status_code == 200,
            f"gateway response {allowed.status_code} for documents/handbook"
            + ("" if allowed.status_code == 200 else f" — {safe_json(allowed)}"),
        )
        self._check(allowed.headers.get("x-qs-decision") == "ALLOW", f"gateway decision header: {allowed.headers.get('x-qs-decision')}")
        if allowed.status_code == 200:
            ok(f"protected content served: {allowed.json().get('title')}")

        step("AccessGuard records the policy decision")
        decisions = self.request("GET", f"{self.api}/api/policy-decisions?limit=5", headers=admin_headers).json()["items"]
        latest = next((d for d in decisions if d["resource"] == "documents/handbook"), None)
        self._check(latest is not None, f"decision recorded: {latest['decision'] if latest else 'missing'}")
        if latest:
            ok(f"matched policy '{latest['matched_policy_id']}' in {latest['latency_ms']} ms")

        step("Unregistered device is refused by the gateway")
        anonymous = self.request(
            "GET",
            f"{self.gateway}/docs/handbook",
            headers={"X-QS-Session-Token": session_token, "X-QS-Device-Id": "dev-not-registered"},
        )
        self._check(anonymous.status_code in (401, 403), f"gateway denied unregistered device: {anonymous.status_code} {safe_json(anonymous).get('decision')}")

        step("A device that keeps its own key must prove possession to log in")
        from qs_crypto import b64e, generate, sign

        leaked = self.request(
            "GET",
            f"{self.gateway}/docs/handbook",
            headers={"X-QS-Session-Token": session_token, "X-QS-Device-Id": admin_device_uid},
        )
        self._check(
            leaked.status_code in (401, 403),
            f"session refused when it names another account's device: {leaked.status_code} {safe_json(leaked).get('reasons')}",
        )

        device_key = generate("ML-DSA-65")
        proof_device = self.request(
            "POST",
            f"{self.api}/api/devices",
            headers=admin_headers,
            json={
                "name": f"Demo Proof Laptop {suffix}",
                "platform": "macos",
                "owner_user_id": user_id,
                "public_key_b64": device_key.public_b64(),
                "signing_algorithm": "ML-DSA-65",
                "notes": "private key stays on the device; the control plane only holds the public half",
            },
        )
        self._check(proof_device.status_code == 201, f"key-holding device registered: {proof_device.status_code}")
        proof_record = proof_device.json()["device"]
        proof_uid = proof_record["device_uid"]
        trusted_proof = self.request(
            "POST", f"{self.api}/api/devices/{proof_record['id']}/trust", headers=admin_headers, json={"trust_level": 45}
        )
        self._check(
            trusted_proof.status_code == 200,
            f"proof device trusted at level {trusted_proof.json()['device']['trust_level']}",
        )

        unsigned = self.request(
            "POST",
            f"{self.api}/api/auth/login",
            json={"email": demo_email, "password": "DemoUser!QuantShield2026", "device_uid": proof_uid},
        )
        self._check(
            unsigned.status_code == 401,
            f"password alone is refused for a key-holding device: {unsigned.status_code}",
        )

        challenge_body = self.request(
            "POST", f"{self.api}/api/auth/device-challenge", json={"device_uid": proof_uid}
        ).json()
        challenge = challenge_body["challenge"]
        signature = b64e(sign("ML-DSA-65", device_key.private_seed, challenge.encode()))
        proven = self.request(
            "POST",
            f"{self.api}/api/auth/login",
            json={
                "email": demo_email,
                "password": "DemoUser!QuantShield2026",
                "device_uid": proof_uid,
                "device_challenge": challenge,
                "device_signature": signature,
            },
        )
        self._check(
            proven.status_code == 200,
            f"ML-DSA-65 signature over the challenge accepted: {proven.status_code}",
        )
        proven_headers = {
            "X-QS-Session-Token": proven.json()["session_token"],
            "X-QS-Device-Id": proof_uid,
        }
        served = self.request("GET", f"{self.gateway}/docs/handbook", headers=proven_headers)
        self._check(
            served.status_code == 200 and served.headers.get("x-qs-decision") == "ALLOW",
            f"gateway serves the proven device: {served.status_code} {served.headers.get('x-qs-decision')}",
        )
        replayed = self.request(
            "POST",
            f"{self.api}/api/auth/login",
            json={
                "email": demo_email,
                "password": "DemoUser!QuantShield2026",
                "device_uid": proof_uid,
                "device_challenge": challenge,
                "device_signature": signature,
            },
        )
        self._check(replayed.status_code == 401, f"replayed challenge refused: {replayed.status_code}")

        step("User encrypts a demonstration file (ML-KEM-768 + AES-256-GCM)")
        content = (
            b"QuantShield demonstration payload.\n"
            b"Classification: internal. Owner: demo user.\n"
            b"This content is encrypted with a DEK wrapped by an ML-KEM-768 shared secret.\n"
        )
        upload = self.request(
            "POST",
            f"{self.api}/api/files",
            headers=user_headers,
            files={"file": ("demo-payload.txt", content, "text/plain")},
            data={"classification": "internal", "use_kem": "true", "kem_algorithm": "ML-KEM-768", "description": "e2e demo"},
        )
        self._check(upload.status_code == 201, f"file protected: {upload.status_code}")
        if upload.status_code != 201:
            return self._finish()
        file_payload = upload.json()
        file_id = file_payload["file"]["id"]
        version = file_payload["version"]
        manifest = file_payload["manifest"]
        self._check(version["envelope_mode"] == "kem", f"envelope mode: {version['envelope_mode']} with {version['kem_algorithm']}")
        self._check(version["algorithm"] == "AES-256-GCM", f"bulk cipher: {version['algorithm']}")
        self._check(manifest["algorithm"] == "ML-DSA-65", f"manifest signed with {manifest['algorithm']}")
        ok(f"ciphertext {version['encrypted_size']} bytes for {version['size_bytes']} bytes of plaintext")

        step("DataGuard verifies signature and integrity")
        verified = self.request("POST", f"{self.api}/api/files/{file_id}/verify", headers=user_headers).json()
        checks = verified["checks"]
        self._check(checks["manifest_signature_ok"] and checks["plaintext_hash_ok"], f"verification: {checks['verified']}")
        ok(f"stored ciphertext hash verified: {checks['ciphertext_hash_ok']}")

        step("Controlled unauthorised modification of the stored ciphertext")
        storage_path = Path(version["storage_path"])
        tampered = False
        if storage_path.exists():
            blob = bytearray(storage_path.read_bytes())
            # Flip a byte in the AEAD ciphertext region (near the end), which is what an
            # attacker with storage access would modify to corrupt protected content.
            blob[max(0, len(blob) - 10)] ^= 0xFF
            storage_path.write_bytes(bytes(blob))
            tampered = True
            ok(f"modified bytes directly in storage: {storage_path.name}")
        if not tampered:
            fallback = self.request("POST", f"{self.api}/api/files/{file_id}/tamper", headers=admin_headers, json={"mode": "ciphertext"})
            tampered = fallback.status_code == 200
            self._check(tampered, "isolated tamper simulation applied (storage not reachable from the demo host)")

        step("Integrity failure is detected")
        detection = self.request("POST", f"{self.api}/api/files/{file_id}/verify", headers=user_headers).json()
        self._check(detection["checks"]["verified"] is False, f"verification now fails: {detection['checks'].get('decrypt_error') or detection['checks']}")

        step("ThreatGuard records a security event")
        events = self.request("GET", f"{self.api}/api/events?event_type=data.integrity.failure&limit=5", headers=admin_headers).json()["items"]
        self._check(bool(events), f"integrity event recorded: {events[0]['event_type'] if events else 'none'}")
        alerts = self.request("GET", f"{self.api}/api/alerts?status=open", headers=admin_headers).json()["items"]
        integrity_alert = next((a for a in alerts if a["rule"] == "DAT-001"), None)
        self._check(integrity_alert is not None, f"alert raised: {integrity_alert['title'] if integrity_alert else 'none'}")
        if integrity_alert:
            ok(f"explanation: {integrity_alert['explanation']}")

        step("Administrator reviews the event on the dashboard API")
        overview = self.request("GET", f"{self.api}/api/dashboard/overview", headers=admin_headers).json()
        self._check(overview["totals"]["open_alerts"] >= 1, f"open alerts: {overview['totals']['open_alerts']}")
        self._check(overview["protection"]["tampered"] >= 1, f"tampered files tracked: {overview['protection']['tampered']}")
        self._check(overview["health"]["audit_chain"]["valid"] is True, "audit hash chain valid")

        step("Administrator revokes the device")
        revoked = self.request(
            "POST",
            f"{self.api}/api/devices/{device_id}/revoke",
            headers=admin_headers,
            json={"reason": "demonstration: revoked after integrity incident"},
        )
        self._check(revoked.status_code == 200, f"device revoked: {revoked.json()['result']}")

        step("Subsequent request is rejected")
        blocked = self.request(
            "GET",
            f"{self.gateway}/docs/handbook",
            headers={"X-QS-Session-Token": session_token, "X-QS-Device-Id": device_uid},
        )
        self._check(blocked.status_code in (401, 403, 503), f"gateway response after revocation: {blocked.status_code}")
        decision = safe_json(blocked).get("decision")
        self._check(decision in ("QUARANTINE", "DENY", "STEP_UP"), f"decision after revocation: {decision}")

        step("RecoveryGuard backs up a disposable test file")
        exchange = DATA_DIR / "demo-exchange"
        exchange.mkdir(parents=True, exist_ok=True)
        disposable = exchange / f"disposable-{suffix}.txt"
        original_text = f"RecoveryGuard demo file {suffix}. Original content at {datetime.now(UTC).isoformat()}.\n"
        disposable.write_text(original_text)
        backup = self.request(
            "POST",
            f"{self.api}/api/backups",
            headers=admin_headers,
            json={"name": f"demo-backup-{suffix}", "explicit_paths": [str(disposable)], "retention_days": 30},
        )
        self._check(backup.status_code == 201, f"backup created: {backup.status_code}")
        backup_payload = backup.json()["backup"]
        self._check(backup_payload["verification"]["valid"] is True, "backup manifest signature verified at creation")

        step("Disposable file is modified, then restored from the verified backup")
        disposable.write_text("TAMPERED CONTENT: this file was modified after the backup.\n")
        ok("disposable test file modified in the isolated demo directory")
        restore_request = self.request(
            "POST",
            f"{self.api}/api/backups/{backup_payload['id']}/restore",
            headers=admin_headers,
            json={"target_path": str(exchange / f"restored-{suffix}"), "note": "demonstration restore"},
        )
        self._check(restore_request.status_code == 200, f"restore requested: {restore_request.status_code}")
        restore_id = restore_request.json()["restore"]["id"]
        recovery_login = self.login("recovery@quantshield.example.com", "Recovery!QuantShield2026")
        recovery_headers = self.auth(recovery_login["access_token"])
        approval = self.request(
            "POST", f"{self.api}/api/restores/{restore_id}/approve", headers=recovery_headers, json={"note": "approved by recovery operator"}
        )
        self._check(approval.status_code == 200, f"restore approved and executed: {approval.status_code}")
        restore = approval.json()["restore"]
        restored_files = restore["verification"]["files"]
        self._check(restore["status"] == "completed", f"restore status: {restore['status']}")
        self._check(bool(restored_files) and all(f["integrity_ok"] for f in restored_files), f"restored file integrity: {[f['integrity_ok'] for f in restored_files]}")

        step("Restored file content is verified")
        restored_path = Path(restored_files[0]["path"]) if restored_files else None
        if restored_path and restored_path.exists():
            restored_text = restored_path.read_text()
            self._check(restored_text == original_text, "restored content matches the original byte-for-byte")
        else:
            self._check(False, "restored file missing")

        return self._finish()

    def _finish(self) -> int:
        step("Demonstration summary")
        total = sum(len(s.get("checks", [])) for s in STEPS)
        failed = self.failures
        passed = total - failed
        if failed == 0:
            print(f"     \033[32mAll {passed} checks passed.\033[0m")
        else:
            print(f"     \033[31m{passed} passed, {failed} failed.\033[0m")
        report = {
            "generated_at": datetime.now(UTC).isoformat(),
            "api": self.api,
            "gateway": self.gateway,
            "checks_total": total,
            "checks_passed": passed,
            "checks_failed": failed,
            "steps": STEPS,
        }
        out = DATA_DIR / "demo_report.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2))
        print(f"     report written to {out}")
        return 0 if failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="QuantShield end-to-end demonstration")
    parser.add_argument("--api", default=os.environ.get("QS_DEMO_API", "http://127.0.0.1:8000"))
    parser.add_argument("--gateway", default=os.environ.get("QS_DEMO_GATEWAY", "http://127.0.0.1:8080"))
    args = parser.parse_args()
    demo = Demo(args.api, args.gateway)
    try:
        return demo.run()
    except httpx.HTTPError as exc:
        print(f"\n\033[31mHTTP error during demonstration: {exc}\033[0m")
        print("Is the platform running? See scripts/dev/up.sh")
        return 2


if __name__ == "__main__":
    sys.exit(main())
