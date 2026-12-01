# SecureSBOM Verify

Free, browser-based SBOM signature verification by [ShiftLeftCyber](https://shiftleftcyber.io) SecureSBOM. Coming soon at `verify.securesbom.com`.

Drop in a signed SBOM and see whether it is cryptographically valid, and who signed it. Then edit it and watch the signature break.

## Your SBOM never leaves your browser

Verification runs entirely on your device. The tool uses the open-source [`securesbom-verifier`](https://github.com/shiftleftcyber/securesbom-verifier) compiled to WebAssembly: the same verifier used by the SecureSBOM API and CLI. This repository is open source so you can check exactly what the page does and what it sends.

The only network requests are:

- **Public key lookup.** If the SBOM references a SecureSBOM key id and you haven't supplied a key, the page fetches that public key from the SecureSBOM key registry. Only the key id is sent.
- **Anonymous usage statistics.** Structural metadata such as format, spec version and component counts, plus the verification result. Never component names, product or supplier names, or SBOM content.
- **Google Analytics**, subject to your consent.

## Supported formats (initial release)

| Format | Embedded signature | Detached signature |
|---|---|---|
| CycloneDX 1.x JSON | ✅ | ✅ |
| AI-SBOM | ✅ | — |
| SPDX 2.2 / 2.3 JSON | — | ✅ |

SPDX 3, digest and attestation verification are planned.

## Status

Early development. Code will land here soon.

## License

[Apache-2.0](LICENSE)
