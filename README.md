# Sentinel

A browser-only demo of encrypted document distribution where every decryption leaves a signed receipt and a traceable mark on the opened PDF.

Built for Smart India Hackathon, problem statement 26237: *Cryptographic Attribution and Immutable Decryption Provenance for Multi-Recipient Encrypted Document Distribution* (Ministry of Defence, Indian Navy / WESEE).

**Live demo:** https://sih-26237-provenance-demo.netlify.app

This is a synthetic demonstration, not an operational military system. Use only synthetic documents and test identities.

## Why

When one sensitive document goes to many recipients and a copy leaks, you want to know whose copy it was. Sentinel encrypts a PDF once for several recipients, records a post-quantum signed event each time someone decrypts it, stamps that copy with a session marker, and lets an investigator match a found PDF back to the event.

## What you can do

- **Overview:** see identities, keys, distributions, ledger health and items needing attention. **Start synthetic walkthrough** creates two test identities and a sample PDF.
- **Distributions:** load or generate a PDF, pick recipients, encrypt, then export or import the package.
- **Recipient desk:** open a package with a local key. The copy gets marked and a decryption receipt is signed.
- **Forensic verification:** drop in any PDF, extract its marker, and see the matching event plus signature and chain checks. Export a JSON evidence report.
- **Event ledger:** search receipts by event, key, document or verification state, and validate the whole hash chain.
- **Key registry and Watermark lab:** enrol or revoke identities, see key history, and watch how the marker survives a re-save but not stripped metadata.

The walkthrough only prepares inputs. Every encryption, signature and check is a real operation you trigger.

## How it works

- The PDF is encrypted once with AES-256-GCM. Each recipient gets their own wrapping key via ML-KEM-768 and HKDF-SHA-256 (`src/core/crypto.ts`).
- On decryption, a random 128-bit token is added as a visible footer on each page and in the PDF `Keywords` field. Only a SHA-256 commitment to it goes into the signed event (`src/core/watermark.ts`).
- Events are signed with ML-DSA-65 and appended to a sequence- and hash-linked ledger in `localStorage` (`src/core/ledger.ts`).
- Forensics goes PDF → marker → commitment → event → signature and chain result (`src/core/forensics.ts`).
- Private keys stay in page memory only. They are never saved or exported, so a reload clears them. Public identities, the ledger and key history survive reloads.

No remote fonts, APIs, telemetry or other outside services are loaded.

## Tech stack

React 19 · TypeScript · Vite 7 · `@noble/post-quantum` 0.8.1 (ML-KEM, ML-DSA) · `pdf-lib` 1.17.1 · Web Crypto · Vitest

## Run locally

Needs Node.js 20.19+ and npm.

```bash
npm ci
npm run dev -- --host 127.0.0.1
npm test          # Vitest: crypto, ledger, forensics, reports, watermark lab
npm run build     # tsc -b && vite build
```

Offline machine: on a connected machine run `npm ci --no-audit --no-fund --ignore-scripts --cache ./npm-cache`, copy the project and `npm-cache` across, then run `npm ci --offline --no-audit --no-fund --ignore-scripts --cache ./npm-cache`. It fails loudly if the cache is incomplete.

## Project layout

```
src/core/            crypto, ledger, forensics, watermark, reports, storage (with tests)
src/core/pqc/        provider boundary and the demo-only PQC provider
src/ui/screens/      one React component per screen
src/ui/state/        app state and actions (useSentinel.ts)
```

## Status and limits

- **Crypto provider:** `@noble/post-quantum` has not been independently audited, does not claim constant-time behaviour, and is not a FIPS-validated module. Swap `src/core/pqc/demoProvider.ts` for a reviewed provider before any real use. See [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), and check their current errata.
- **Ledger:** single-browser and tamper-evident, not immutable. There are no independent validators or external checkpoints, so anyone with access to the browser can rewrite it. Revocation is kept in a separate, unsigned log.
- **Watermark:** PDFs up to 20 MiB. Only a `pdf-lib` re-save is shown to keep the marker. Cropping, conversion and print-and-scan are untested, and removing `Keywords` breaks extraction even if the footer remains.
- **Attribution:** a valid signature shows an enrolled key signed the event. It does not prove who used the key or who leaked a file. A marker match links a file to an event, not to guilt.
- **Keys:** no private-key backup. Browser memory and storage are not hardware-protected. Evidence reports never include private keys and redact the full token unless you opt in.

## Author

Mohammed Assrarullah ([@Assrar2007](https://github.com/Assrar2007)), B.Tech AI & Data Science, BSA Crescent Institute, Chennai.
