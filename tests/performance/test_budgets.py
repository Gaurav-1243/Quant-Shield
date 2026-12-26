"""Performance budgets on the local development baseline.

Budgets are deliberately loose (they guard against algorithmic regressions such
as an accidental per-request keypair generation), not absolute production SLOs.
Measured values are printed so they can be quoted in the test log.
"""

from __future__ import annotations

import statistics
import time

from qs_crypto import aead, generate, decapsulate, encapsulate, sign, verify
from qs_policy import AccessRequest, Context, DeviceContext, PolicyCondition, PolicyRule, Subject, evaluate
from qs_threatguard import AnomalyEngine
from qs_threatguard.anomaly import features_from_window


def _p95(samples: list[float]) -> float:
    return statistics.quantiles(samples, n=20)[18] if len(samples) > 20 else max(samples)


def test_kem_handshake_latency():
    material = generate("ML-KEM-768")
    samples = []
    for _ in range(20):
        start = time.perf_counter()
        ciphertext, secret = encapsulate("ML-KEM-768", material.public_key)
        assert decapsulate("ML-KEM-768", material.private_seed, ciphertext) == secret
        samples.append((time.perf_counter() - start) * 1000)
    print(f"ML-KEM-768 encap+decap p95: {_p95(samples):.2f} ms")
    assert _p95(samples) < 50


def test_ml_dsa_sign_verify_latency():
    material = generate("ML-DSA-65")
    message = b"policy bundle v42"
    samples = []
    for _ in range(20):
        start = time.perf_counter()
        signature = sign("ML-DSA-65", material.private_seed, message)
        verify("ML-DSA-65", material.public_key, signature, message)
        samples.append((time.perf_counter() - start) * 1000)
    print(f"ML-DSA-65 sign+verify p95: {_p95(samples):.2f} ms")
    assert _p95(samples) < 60


def test_aes_gcm_throughput_megabytes_per_second():
    key = bytes(range(32))
    payload = b"\x00" * (4 * 1024 * 1024)
    start = time.perf_counter()
    sealed = aead.seal(payload, key, "perf-key", aad=b"perf")
    opened = aead.open_sealed(sealed, key, aad=b"perf")
    elapsed = time.perf_counter() - start
    assert opened == payload
    mbps = (len(payload) / (1024 * 1024)) / elapsed
    print(f"AES-256-GCM seal+open throughput: {mbps:.0f} MiB/s")
    assert mbps > 20


def test_policy_evaluation_latency():
    policy = PolicyRule(
        id="perf-read",
        name="analyst reads documents",
        priority=10,
        decision="ALLOW",
        resources=("documents/*",),
        actions=("read",),
        roles=("analyst",),
        conditions=PolicyCondition(min_device_trust=40, max_risk_score=70.0),
    )
    request = AccessRequest(
        subject=Subject(user_id="perf-user", email="analyst@quantshield.example.com", role="analyst", status="active"),
        device=DeviceContext(device_id="perf-device", status="trusted", trust_level=60, attested=False, key_valid=True),
        resource="documents/handbook",
        action="read",
        context=Context(risk_score=10.0, ip_address="10.0.0.5", gateway_id="gw-1"),
    )
    samples = []
    for _ in range(200):
        start = time.perf_counter()
        evaluate(request, [policy])
        samples.append((time.perf_counter() - start) * 1000)
    print(f"policy evaluation p95: {_p95(samples):.3f} ms")
    assert _p95(samples) < 5


def test_threat_detection_latency():
    engine = AnomalyEngine()

    def features(hour: int, events: int, failures: int) -> list[float]:
        return features_from_window(
            total_events=events,
            distinct_types=3,
            failures=failures,
            high_severity=0,
            hour_local=hour,
            distinct_sources=2,
        )

    for _index in range(60):
        engine.statistical.observe(features(10, 5, 0))
        engine.forest.observe(features(10, 5, 0))
    # Training happens off the request path; train once here to measure steady state.
    engine.warm_up(timeout=30)
    start = time.perf_counter()
    result = engine.evaluate(features(23, 40, 12))
    elapsed = (time.perf_counter() - start) * 1000
    print(f"anomaly evaluation: {elapsed:.2f} ms (score {result.score:.0f})")
    assert elapsed < 25
