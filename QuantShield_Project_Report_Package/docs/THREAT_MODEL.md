# Threat Model — QuantShield

## Assets
User identities, device credentials, gateway policy, server workloads, application data, cryptographic keys, audit evidence and recovery copies.

## Trust boundaries
1. User and endpoint to gateway.
2. Gateway to protected application.
3. Server agent to host operating system.
4. Management plane to enforcement components.
5. Production environment to key custody.
6. Production environment to backup/recovery environment.

## Adversaries
External credential thief, malware operator, compromised endpoint user, malicious insider, compromised application, ransomware operator and attacker with partial administrative access.

## Security objectives
Prevent unauthorized access where controls permit; minimize privilege; detect tampering; preserve trustworthy evidence; isolate recovery; support key rotation and revocation.

## Important assumptions and limitations
A compromised unlocked endpoint may misuse an active session. Application vulnerabilities can expose data available to the application. An attacker controlling all administrative and trust anchors may defeat controls. IP and geolocation are contextual signals, not identity proof. PQC does not fix software vulnerabilities.

## Required validation
Test negative authorization paths, device revocation, policy failure, management-plane outage, tampering, backup isolation, recovery, key rotation and signed update verification.
