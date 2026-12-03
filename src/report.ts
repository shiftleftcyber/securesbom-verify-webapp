import { verifierVersion } from '@/verifier/wasmClient'
import { describe } from '@/verifier/tiers'
import type { VerificationOutcome } from '@/verifier/types'

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(text),
  )
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

/** Builds and downloads a JSON verification report. Generated locally. */
export async function downloadReport(
  outcome: VerificationOutcome,
  sbomText: string,
  signatureText: string,
): Promise<void> {
  const copy = describe(outcome)
  const report = {
    tool: 'SecureSBOM Verify',
    tool_url: location.origin,
    verifier: {
      name: 'securesbom-verifier',
      version: verifierVersion ?? 'unknown',
    },
    verified_at: new Date().toISOString(),
    result: {
      tier: outcome.tier,
      summary: copy.title,
      explanation: copy.body,
      format: outcome.format,
      spec_version: outcome.specVersion,
      signature_mode: outcome.mode,
      algorithm: outcome.algorithm,
      key_source: outcome.keySource,
      signer: outcome.signer,
      detail: outcome.detail,
    },
    sbom_sha256: await sha256Hex(sbomText),
    signature_sha256: signatureText
      ? await sha256Hex(signatureText)
      : undefined,
    note: 'A valid signature proves integrity and origin, not that the SBOM is accurate or the software is safe.',
  }
  const blob = new Blob([`${JSON.stringify(report, null, 2)}\n`], {
    type: 'application/json',
  })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `sbom-verification-${report.verified_at.slice(0, 10)}.json`
  link.click()
  URL.revokeObjectURL(url)
}
