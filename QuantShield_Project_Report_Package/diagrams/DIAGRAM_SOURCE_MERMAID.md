# QuantShield diagram source

These Mermaid diagrams are editable source alternatives to the SVG files.

## 1. High-level architecture

```mermaid
flowchart TB
  U[Employees and administrators] --> ID[Identity and device trust]
  ID --> GW[QuantShield Gateway]
  GW --> APP[Protected applications and APIs]
  AG[QuantShield Server Agent] --> HOST[Protected server and host controls]
  APP --> HOST
  CP[Control plane: API, dashboard, policy] --> ID
  CP --> GW
  CP --> AG
  CR[QuantumGuard: KMS/HSM and PQC policy] --> GW
  CR --> AG
  AG --> EV[Telemetry and audit pipeline]
  GW --> EV
  EV --> TG[ThreatGuard]
  TG --> RG[RecoveryGuard]
  RG --> BK[Isolated backup and restore environment]
  DG[DataGuard: encryption and integrity] --> HOST
```

## 2. Identity and access workflow

```mermaid
flowchart TD
  A[User requests protected resource] --> B[Authenticate user]
  B --> C[Verify registered device and device evidence]
  C --> D[Collect resource, action, session and risk context]
  D --> E[Policy decision point]
  E -->|Allow| F[Gateway enforces scoped access]
  E -->|Step-up| G[Additional factor or approval]
  G --> E
  E -->|Deny| H[Reject and audit]
  F --> I[Server agent enforces host-level controls]
  I --> J[Monitor session and events]
  J --> K[Re-evaluate or revoke when risk changes]
```

## 3. Data protection and recovery

```mermaid
flowchart LR
  A[Application data] --> B[Authorization check]
  B --> C[Authenticated encryption]
  C --> D[Protected data store]
  D --> E[Integrity manifest and version evidence]
  E --> F[Independent audit anchor]
  D --> G[Isolated backup process]
  G --> H[Immutable or retention-protected backup]
  H --> I[Restore verification]
  I --> J[Approved recovery environment]
```

## 4. Threat response

```mermaid
flowchart TD
  A[Gateway, identity and agent telemetry] --> B[Event normalization]
  B --> C[Rules and anomaly analysis]
  C --> D{Risk threshold met?}
  D -->|No| E[Continue monitoring]
  D -->|Yes| F[Alert and incident record]
  F --> G[Contain session, device or host]
  G --> H[Analyst review and evidence preservation]
  H --> I{Data or service recovery needed?}
  I -->|Yes| J[Verify recovery point]
  J --> K[Restore in controlled environment]
  I -->|No| L[Revalidate and return to service]
  K --> L
```

## 5. Cryptographic key hierarchy

```mermaid
flowchart TB
  H[HSM or managed key custody] --> R[Root and recovery trust anchors]
  R --> I[Identity and signing key lifecycle]
  R --> K[Key-encryption key lifecycle]
  K --> D[Data-encryption keys]
  I --> S[Signed policies, manifests and audit evidence]
  D --> E[Encrypted application data]
  R -. separate administrative control .-> B[Recovery key domain]
  B --> V[Verified backup restoration]
```

## 6. Implementation roadmap

```mermaid
flowchart LR
  P0[0: Threat model and requirements] --> P1[1: Identity and policy]
  P1 --> P2[2: Gateway and server agent]
  P2 --> P3[3: Integrity and isolated recovery]
  P3 --> P4[4: PQC proof of concept]
  P4 --> P5[5: Threat analytics]
  P5 --> P6[6: Independent security validation]
```
