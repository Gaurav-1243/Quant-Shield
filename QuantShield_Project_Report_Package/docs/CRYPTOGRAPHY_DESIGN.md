# Cryptography Design — Initial Requirements

- Use standards-based, maintained cryptographic libraries.
- Evaluate NIST FIPS 203 ML-KEM for key establishment.
- Evaluate NIST FIPS 204 ML-DSA and/or FIPS 205 SLH-DSA for signatures where appropriate.
- Use authenticated encryption such as AES-256-GCM for bulk data, with strict nonce management.
- Do not use ML-KEM as a bulk data cipher.
- Any hybrid classical/PQC protocol must be explicitly specified, reviewed, tested for downgrade resistance and implemented using a maintained protocol/library.
- Keep key-encryption keys, data-encryption keys, identity keys and recovery credentials separated by purpose and administrative domain.
- Define rotation, revocation, backup, recovery and algorithm migration before production use.
- Never invent a cryptographic algorithm or combine secrets ad hoc.

This document is a starting point, not a protocol specification or cryptographic approval.
