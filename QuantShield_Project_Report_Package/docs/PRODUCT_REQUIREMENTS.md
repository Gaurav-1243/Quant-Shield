# Product Requirements — QuantShield

## Goal
Protect a narrowly scoped enterprise test application and server using device-aware Zero Trust access, host enforcement, tamper evidence and independently controlled recovery.

## Primary users
- Security administrator
- IT/device administrator
- Employee/end user
- Incident responder
- Auditor

## MVP functional requirements
1. Register and revoke users and test devices.
2. Authenticate users with an established identity provider and MFA/passkeys.
3. Evaluate access per resource and action.
4. Enforce policy at the gateway and host.
5. Collect protected audit events.
6. Detect controlled changes to selected files.
7. Verify and restore a test backup from an isolated location.
8. Demonstrate a PQC library integration in a documented lab protocol.

## Non-functional requirements
- Least privilege and separation of duties.
- Secure defaults and documented failure behaviour.
- Signed builds and updates.
- Observable, testable behaviour.
- No custom cryptographic primitives.
- Reproducible tests and documented limitations.

## Out of scope for MVP
Multi-cloud fleet support, universal endpoint protection, autonomous AI response, quantum-state data storage and production certification.
