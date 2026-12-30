# Presencis Verify Action

Check a bill of materials (BOM), receipt, or signed TFPAK001 pack on the runner. Verification uses local files, Node.js 22 or newer, and the bundled verifier. It makes no network requests and needs no package installation.

## GitHub Actions

After checking out your repository, run the action on a Linux runner with Node 22 or newer. Replace `COMMIT_SHA` with the reviewed action commit.

```yaml
- name: Verify receipt
  id: receipt
  uses: Presencis-com/verify-action@COMMIT_SHA
  with:
    path: evidence/metered-receipt.json
    fail-on-warnings: 'true'
```

For a signed pack, set `path` to the pack and `pins` to a trusted publisher key file. Provision the pins independently of the pack. For pull requests, obtain the pins and verification workflow from a trusted revision.

| Input | Behavior |
| --- | --- |
| `path` | Required file inside the workspace. JSON input is limited to 512 KiB. |
| `mode` | `auto` selects pack verification for a `.tfpak` suffix and JSON review otherwise. Use `bom` or `tfpak` to select explicitly. |
| `pins` | Required for packs. The JSON object contains `ed25519_pk_hex` (64 hex digits) and `mldsa65_pk_hex` (3,904 hex digits). Limit 16,384 bytes. |
| `require-human-crafted` | Defaults to `true`. Requires signed human-declared custody. Setting it to `false` still checks signatures, integrity, publisher pins and the custody commitment. |
| `fail-on-warnings` | Defaults to `false`. Set to `true` to reject any warning, including an unmetered compute estimate or an inventory-only review. |
| `fail-on-expired` | Defaults to `true`. A Living VSBOM fails at or after `expires_at`. Setting this to `false` keeps the expiry warning. |
| `as-of` | RFC 3339 review time. Defaults to current UTC time. Pin it for reproducible reviews. |
| `skeleton-out` | New relative output file for a CycloneDX or SPDX draft. Its parent directory must exist. Published only after policy checks pass. |

Read `ok`, `format`, `errors-count`, `warnings-count`, `summary-json`, and `skeleton-path` from the step outputs. The step summary includes diagnostic messages and findings. A refusal sets a nonzero exit status. The skeleton path is empty when no file was written.

## Local use

Run from the workspace root. File access uses open directory handles and rejects symbolic links in workspace paths.

```sh
node src/action.mjs examples/living-vsbom.json --as-of 2026-12-24T12:00:00Z
node src/action.mjs examples/cyclonedx-1.6.json --skeleton-out living-vsbom-skeleton.json
node src/action.mjs test/fixtures/sample.tfpak --pins test/fixtures/publisher-pins.json
npm test
```

The CLI prints a JSON report. The pack and keys under `test/fixtures` form a public test pair.

## What gets checked

- **Presencis JSON** uses seven pinned Draft 2020-12 schemas covering AI-BOM, CBOM, VSBOM, Living VSBOM, BOM composition, LIP-COMPUTE, and metered receipts. Additional checks reconcile coverage, expiry, energy counters and mandate caps. Signature fields in these JSON documents receive structural checks. [Specifications](https://presencis.dev/specs/) · [Schema directory](https://presencis.dev/schemas/) · DOIs: [`10.5281/zenodo.25585310`](https://doi.org/10.5281/zenodo.25585310) (LIVING-VSBOM 1.0), [`10.5281/zenodo.25585394`](https://doi.org/10.5281/zenodo.25585394) (LIP-COMPUTE 1.0), [`10.5281/zenodo.25585412`](https://doi.org/10.5281/zenodo.25585412) (PRESENCIS-METERED-RECEIPT 1.0)
- **CycloneDX 1.4–1.6 and SPDX 2.2–2.3** get a CRA B1–B4 Reality Check covering component identity and strong checksums, package URLs, supplier details, dependency declarations, cryptographic inventory and freshness. Each finding describes evidence in the document. Legal conformity and runtime behavior require separate evidence. The draft records gaps and sets expiry to the review instant. Its RFC 6962 single-leaf root is SHA-256 over a zero byte followed by the exact input bytes, including whitespace and any UTF-8 byte-order mark.
- **TFPAK001** uses the bundled verifier from `@presencis/verify@0.1.0`. It checks the 128,499-byte WASM module against SHA-256 `523cf4ee412363ed66595c11b78b08836f58504d069dc6fd1eeb9d21e1314d71` before loading it. Pack limit is 67,179,885 bytes. The report includes separate verdicts for signatures, integrity, publisher trust, custody, and policy. [Verifier](https://presencis.dev/verify/) · [npm package](https://www.npmjs.com/package/@presencis/verify) · Software DOI: [`10.5281/zenodo.25585459`](https://doi.org/10.5281/zenodo.25585459)

## Related Canonical References

- **Presencis Global Capability Platform (1 API · 1 MCP · 1 KEY, Ed25519 + ML-DSA-65 receipts):** https://presencis.dev/apis/
- **Offline Proof Passport (in-browser Ed25519 + ML-DSA-65 verifier):** https://verify.presencis.dev/
- **MCP Server & Headless CLI (`@presencis/mcp`):** https://www.npmjs.com/package/@presencis/mcp
- **Interactive X-Ray Labs & Open Benchmarks (Hugging Face):** [Model X-Ray](https://huggingface.co/spaces/presencis/model-xray) · [Trojan Text X-Ray](https://huggingface.co/spaces/presencis/trojan-text-xray) · [Deterministic vs. Probabilistic Guardrails](https://huggingface.co/spaces/presencis/deterministic-vs-probabilistic-guardrails) ([dataset](https://huggingface.co/datasets/presencis/guardrail-benchmark-v1)) · [PQC Countdown X-Ray](https://huggingface.co/spaces/presencis/pqc-countdown-xray)
- **Open Verification Schemas Dataset (Hugging Face, SchemaStore `#7009`):** https://huggingface.co/datasets/presencis/open-verification-schemas
- **Formal Verification, PQC & AI Assurance Commissions:** https://presencis.dev/commissions/formal-verification/

Licensed under [Apache-2.0](LICENSE).
