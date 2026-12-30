# Sentinel — SIH 26237 provenance demo

A local-only prototype for **Cryptographic Attribution and Immutable Decryption Provenance for Multi-Recipient Encrypted Document Distribution** (Ministry of Defence, Indian Navy / WESEE).

This is a synthetic demonstration, not an operational military system. It creates real ML-KEM and ML-DSA keys for demo identities, encrypts PDF bytes locally, records signed decryption receipts in browser storage, and checks marked PDFs against the local event chain.

## Run locally

Requirements: Node.js 20.19 or newer and npm. The project has no runtime server dependency beyond Vite’s loopback development server.

```powershell
npm ci
npm run dev -- --host 127.0.0.1
```

Open the localhost URL printed by Vite. The app opens on **Overview**. Press **Start synthetic walkthrough** to generate two test identities and a synthetic PDF, then follow the walkthrough bar through Distributions → Recipient desk → Event ledger → Forensic verification. The walkthrough only prepares inputs; every encryption, decryption, signature, and verification is a real operation you trigger. Use only synthetic documents and test identities.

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

`src/core/crypto.test.ts` (original, unchanged) covers two-recipient distribution/decryption, wrong keys and ciphertext tampering, canonical signed events, signature/ledger validation, malformed packages, revoked identities, ambiguous markers, and marker extraction after reopen and re-save.

`src/core/features.test.ts` covers dashboard counts and step/integrity states, session package history (ordering, dedupe, export/opened status, no key material in summaries), ledger search and filters (text, event ID, key ID, document ID/digest, verification state, tampered signature, unknown key), evidence report contents (schema version, file digest, event, public key, ledger validation, caveats, token redaction, no private keys), all five watermark-lab cases, key revocation history, and public-only persistence.

Last run (2026-12-30): `npm test` → 2 files, 17 tests passed; `npm run build` → `tsc -b` and `vite build` succeeded. The new screens were checked in a browser at desktop width and at 375 px mobile width, through a full walkthrough; the only network requests were to the local Vite server.

## Screens

| Screen | What it does |
| --- | --- |
| **Overview** (landing) | Counts for enrolled identities, active/revoked keys, distributions this session, ledger entries, and forensic outcomes; ledger integrity (checking / valid / needs review); five-step guided workflow driven by real state; latest events, recent distributions, and a “needs attention” list; one-click synthetic walkthrough. |
| **Distributions** | Load a PDF or generate a synthetic one, select recipients, encrypt. Session package list (memory only), package detail (digest, algorithm profile, envelope metadata, decryption counts, status: created / exported / imported / opened), export, import with malformed-package feedback, “Start another” without losing the list. |
| **Recipient desk** | Choose a session or imported package and a local key with its private key in memory, then decrypt, mark, and sign. Shows sequence, event, signer, a masked marker and commitment, and offers download, verify, and ledger links. |
| **Forensic verification** | Inspect any PDF or the latest marked copy. Shows marker extraction (found / not found / ambiguous / unreadable), the matching event, signature and chain results, evidence details, and warnings, with a link to the signed event in the ledger. Exports a JSON evidence report; the token is redacted unless you opt in. |
| **Event ledger** | Full-text search plus filters for event ID, recipient key ID, document ID/digest, and verification state. Each entry is checked for its signature and hash link. Detail panel shows every signed field, “revoked at signing?” from key history, and the canonical JSON. **Validate full chain** button; the forensic match is highlighted. |
| **Key registry** | Shows whether private keys are in memory, with a **Discard session keys now** button that does what a reload does. Enroll identities, see fingerprints, active/revoked status, and per-key lifecycle history (enrolled / revoked / re-authorized). Export the public registry. Key limitations are explained. |
| **Watermark lab** | Shows exactly what is embedded (a visible footer and a PDF Keywords token), extracts and matches through the same code as forensics, and runs five cases: marker present, re-saved, metadata stripped, ambiguous marker, invalid PDF. |

Navigation uses hash routes (`#/ledger`, …), so browser back/forward work. The app has a skip link and breadcrumbs, and moves focus to the page heading on navigation. On narrow screens the sidebar becomes a drawer that Escape closes. Focus rings are visible, and `prefers-reduced-motion` is respected. Only system fonts are used.

## Architecture

- `src/core/crypto.ts`: one AES-256-GCM content encryption; ML-KEM-768 encapsulation per recipient; HKDF-SHA-256 key wrapping; digest verification; canonical event signing and verification.
- `src/core/pqc/`: small provider boundary and the explicitly demo-only JavaScript provider.
- `src/core/watermark.ts`: locally generated PDF fixture, visible per-page session footer, PDF keyword token, and metadata extraction.
- `src/core/ledger.ts`: signed-event admission and sequence/hash-linked ledger validation.
- `src/core/ledgerQuery.ts`: per-entry verification state and ledger search/filtering.
- `src/core/forensics.ts`: PDF inspection → marker → commitment → event → signature/chain result; token masking.
- `src/core/report.ts`: evidence report (`sih26237.evidence-report.v2`).
- `src/core/packageHistory.ts`: session package list and display-safe package summaries.
- `src/core/dashboard.ts`: Overview counts, workflow steps, and attention items.
- `src/core/watermarkLab.ts`: watermark lab transformations and embedding description.
- `src/core/keyLifecycle.ts`: unsigned local key lifecycle log (enrol/revoke/re-authorize).
- `src/core/storage.ts`: localStorage load/save for public records only; strips private-key fields defensively.
- `src/ui/App.tsx`: shell, navigation, and routing. `src/ui/state/useSentinel.ts`: app state and actions. `src/ui/screens/*`: one component per screen. `src/ui/components.tsx`: shared UI pieces.

### Storage behaviour

| Data | Where | Survives reload? |
| --- | --- | --- |
| Public identities (labels, key IDs, public keys, revoked flag) | `localStorage` `sih26237.public-identities.v1` | Yes |
| Signed ledger entries | `localStorage` `sih26237.ledger.v1` | Yes |
| Key lifecycle history (unsigned) | `localStorage` `sih26237.key-lifecycle.v1` | Yes |
| ML-KEM / ML-DSA private keys | Page memory only | **No**, never persisted or exported |
| Session packages, marked copies, forensic runs | Page memory only | No (export packages and reports to keep them) |

There is no private-key backup or export. No defensible, tested design for one is implemented, so none is offered.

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

The checked transformation is opening and re-saving the PDF with `pdf-lib`. No robustness testing has been performed for cropping, editing, compression by other tools, format conversion, printing/scanning, or perceptual similarity. A PDF tool that removes `Keywords` can make the marker unextractable even if footer text remains. The watermark is neither invisible nor guaranteed to survive tampering; ambiguity and missing markers are reported. The **Watermark lab** shows this directly: stripping `Keywords` makes extraction fail even though the visible footer remains, and only a pdf-lib re-save is shown to preserve the marker.

## Ledger and trust model

Each entry contains the canonical event, ML-DSA signature, sequence number, previous-entry hash, and current-entry hash. The browser verifies signer signatures and the full chain before reporting valid. Duplicate event IDs, broken links, sequence errors, hash changes, unknown keys, and bad signatures are rejected or flagged.

This is a **single-browser, local-storage, tamper-evident prototype**, not an immutable ledger. It has no independent validator processes, validator key custody, quorum, or external checkpoint. A browser/device administrator can change the ledger and public-key registry, or replace local keys; a trusted copy or independently controlled witness is needed to detect a complete rewrite. Revocation prevents future use in this UI but does not invalidate historical signatures or establish when compromise occurred. Revocation and re-authorization are recorded in a separate, unsigned key lifecycle log, so signed ledger events are never rewritten; the ledger detail panel uses that log to show whether a key was revoked at signing time, which is only as trustworthy as browser storage.

## Attribution and privacy limitations

A valid ML-DSA signature shows that the corresponding enrolled key signed the event. It does not prove which person controlled or used that key, who leaked a file, or that the document’s chain of custody was intact. A watermark match is an association with an event, not proof of guilt; markers may be copied, transferred, altered, or removed.

Private keys are not backed up; reload clears them. Browser memory and storage are not hardware protected. The exported public registry and evidence report contain public keys and metadata, not private keys. Evidence reports (`sih26237.evidence-report.v2`) include the inspected file's SHA-256, the matched signed entry, the signer's public keys, full-chain validation, provider status (`fipsValidated: false`), and trust caveats. They never include private keys, and they leave out the full marker token unless the user opts in, because it is sensitive correlation data. Exported reports should be preserved and verified independently with a trusted public-key identity binding; the demo does not provide that binding or validator attestations.
