# Sentinel — SIH 26237 provenance demo

A local-only prototype for **Cryptographic Attribution and Immutable Decryption Provenance for Multi-Recipient Encrypted Document Distribution** (Ministry of Defence, Indian Navy / WESEE).

This is a synthetic demonstration, not an operational military system. It creates real ML-KEM and ML-DSA keys for demo identities, encrypts PDF bytes locally, records signed decryption receipts in browser storage, and checks marked PDFs against the local event chain.

## Run locally

Requirements: Node.js 20.19 or newer and npm. The project has no runtime server dependency beyond Vite’s loopback development server.

```powershell
npm ci
npm run dev -- --host 127.0.0.1
```

Open the localhost URL printed by Vite. Use **Key registry → Create two demo identities**, then work through **Distribution → Recipient desk → Event ledger → Forensic check**. For a same-browser walkthrough, **Continue as local recipient** passes the in-memory package directly to the recipient desk; the encrypted package can also be exported and imported through the file controls. Use only synthetic documents and test identities.

To prepare dependencies on a connected staging machine for later offline installation:

```powershell
npm ci --no-audit --no-fund --ignore-scripts --cache .\npm-cache
```

Copy the project (including `package-lock.json`) and that `npm-cache` directory to the disconnected machine, then run:

```powershell
npm ci --offline --no-audit --no-fund --ignore-scripts --cache .\npm-cache
npm run dev -- --host 127.0.0.1
```

`npm ci --offline` fails explicitly if the cache is incomplete; do not switch to an online install on the disconnected machine. The runtime UI loads no remote fonts, APIs, telemetry, KMS, blockchain, or other external service. Only the local Vite server is used.

## Build and tests

```powershell
npm test
npm run build
```

Tests use generated keys and a locally generated synthetic PDF. They cover two-recipient distribution/decryption, wrong keys and ciphertext tampering, canonical signed events, signature/ledger validation, malformed packages, revoked identities, ambiguous markers, and PDF marker extraction after reopen and re-save.

## Architecture

- `src/core/crypto.ts`: one AES-256-GCM content encryption; ML-KEM-768 encapsulation per recipient; HKDF-SHA-256 key wrapping; digest verification; canonical event signing and verification.
- `src/core/pqc/`: small provider boundary and the explicitly demo-only JavaScript provider.
- `src/core/watermark.ts`: locally generated PDF fixture, visible per-page session footer, PDF keyword token, and metadata extraction.
- `src/core/ledger.ts`: signed-event admission and sequence/hash-linked ledger validation.
- `src/ui/App.tsx`: distribution, recipient, ledger, forensic verification, and key-registry screens.
- Public identities and ledger entries are stored in this browser’s `localStorage`. KEM and signing private keys exist only in page memory and are lost on reload. They are never included in packages, exported reports, or ledger entries.

### Algorithms and provider status

- Content: Web Crypto API AES-256-GCM, with a fresh random content key and nonce; authenticated data binds the document ID.
- Recipient key establishment: NIST ML-KEM-768 (FIPS 203), used to derive a separate AES wrapping key for each recipient.
- Event signatures: NIST ML-DSA-65 (FIPS 204).
- Key derivation: Web Crypto API HKDF-SHA-256.
- PQC package: `@noble/post-quantum` **0.8.1**, pinned in `package.json` and `package-lock.json`; PDF handling uses `pdf-lib` **1.17.1**.

The selected JavaScript implementation has NIST-vector and differential testing, but its upstream project states that it has **not been independently audited**, does not claim constant-time behavior, and uses floating-point quotient estimates in ML-DSA arithmetic despite FIPS 204 §3.6.4’s no-floating-point requirement. It is not a FIPS-validated cryptographic module. This provider is only for synthetic prototype data; it is not suitable for real classified, sensitive, or high-assurance key use. Replace `src/core/pqc/demoProvider.ts` with a reviewed, platform-appropriate provider before any real deployment.

The current NIST publication pages (checked 2026-12-29) list potential-update spreadsheets for both standards. FIPS 203’s page notes an identified issue (planning note 2025-11-17); FIPS 204’s page notes several minor issues (planning note 2026-07-31). This demo has **not established that the selected provider incorporates each potential correction**. Re-check the official errata and provider interoperability before relying on an implementation. Algorithm standardization does not establish provider validation or conformance.

- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [FIPS 203 potential updates](https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx)
- [FIPS 204 potential updates](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx)

## PDF watermark scope

Only PDFs up to 20 MiB are supported. Each decryption generates a random 128-bit session token, adds it as a visible footer to each page and stores it in PDF `Keywords`; only a SHA-256 commitment is included in the signed ledger event. The verifier extracts the token from PDF metadata and matches the commitment.

The checked transformation is opening and re-saving the PDF with `pdf-lib`. No robustness testing has been performed for cropping, editing, compression by other tools, format conversion, printing/scanning, or perceptual similarity. A PDF tool that removes `Keywords` can make the marker unextractable even if footer text remains. The watermark is neither invisible nor guaranteed to survive tampering; ambiguity and missing markers are reported.

## Ledger and trust model

Each entry contains the canonical event, ML-DSA signature, sequence number, previous-entry hash, and current-entry hash. The browser verifies signer signatures and the full chain before reporting valid. Duplicate event IDs, broken links, sequence errors, hash changes, unknown keys, and bad signatures are rejected or flagged.

This is a **single-browser, local-storage, tamper-evident prototype**, not an immutable ledger. It has no independent validator processes, validator key custody, quorum, or external checkpoint. A browser/device administrator can change the ledger and public-key registry, or replace local keys; a trusted copy or independently controlled witness is needed to detect a complete rewrite. Revocation prevents future use in this UI but does not invalidate historical signatures or establish when compromise occurred.

## Attribution and privacy limitations

A valid ML-DSA signature shows that the corresponding enrolled key signed the event. It does not prove which person controlled or used that key, who leaked a file, or that the document’s chain of custody was intact. A watermark match is an association with an event, not proof of guilt; markers may be copied, transferred, altered, or removed.

Private keys are not backed up; reload clears them. Browser memory and storage are not hardware protected. The exported public registry and evidence report contain public keys and metadata, not private keys. Exported reports should be preserved and verified independently with a trusted public-key identity binding; the demo does not provide that binding or validator attestations.
