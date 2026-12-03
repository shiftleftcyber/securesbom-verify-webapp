import { formatLabel } from './detect'
import type { Tier, VerificationOutcome } from './types'

export type Tone = 'success' | 'warning' | 'danger' | 'neutral'

export interface TierCopy {
  tone: Tone
  title: string
  body: string
}

const signerName = (o: VerificationOutcome) => {
  const name = o.signer?.orgName
  const domain = o.signer?.orgDomain
  if (name && domain) return `${name} (${domain})`
  return name || domain || 'a SecureSBOM customer'
}

/** Result wording for each trust tier (ADR 0001, D5). */
export function describe(o: VerificationOutcome): TierCopy {
  const format = `${formatLabel[o.format]}${o.specVersion ? ` ${o.specVersion}` : ''}`
  const copy: Record<Tier, () => TierCopy> = {
    registered: () => ({
      tone: 'success',
      title: `Verified: signed by ${signerName(o)}`,
      body: `This ${format} SBOM has not changed since it was signed with a key registered with SecureSBOM.`,
    }),
    provided: () => ({
      tone: 'success',
      title: 'Valid signature for the key you provided',
      body: `This ${format} SBOM has not changed since it was signed with your key. Who signed it is only as trustworthy as where you got that key.`,
    }),
    demo: () => ({
      tone: 'warning',
      title: 'Valid, but signed with the public demo key',
      body: 'The signature is mathematically valid, but anyone can sign with the SecureSBOM demo key. It proves nothing about who produced this SBOM.',
    }),
    'self-asserted': () => ({
      tone: 'warning',
      title: 'Valid, but only against a key inside the document',
      body:
        o.keyLookup === 'error'
          ? 'We could not reach the SecureSBOM key registry, so the only key available was the one embedded in the SBOM. Anyone who alters the SBOM can replace that key too. Provide the public key from a source you trust.'
          : 'The key travels inside the SBOM and is not registered with SecureSBOM. Anyone who alters the SBOM can replace that key too. Provide the public key from a source you trust.',
    }),
    invalid: () => ({
      tone: 'danger',
      title: 'Signature does not match',
      body: 'This SBOM has been modified since it was signed, or the signature was made with a different key. Do not trust its contents.',
    }),
    unsigned: () => ({
      tone: 'neutral',
      title: 'This SBOM is not signed',
      body:
        o.format === 'spdx2'
          ? 'SPDX signatures are detached. Add the signature file to verify it.'
          : 'Nothing proves who produced this SBOM or that it was not changed on its way to you.',
    }),
    'needs-key': () => ({
      tone: 'neutral',
      title: 'A public key is needed',
      body:
        o.keyLookup === 'error'
          ? 'We could not reach the SecureSBOM key registry. Upload the signer’s public key, or try again.'
          : o.keyLookup === 'not_found'
            ? 'The key id is not registered with SecureSBOM. Upload the signer’s public key to verify.'
            : 'Upload the signer’s public key (PEM or JWK), or enter their SecureSBOM key id.',
    }),
    'coming-soon': () => ({
      tone: 'neutral',
      title: 'SPDX 3 support is coming soon',
      body: 'SecureSBOM will sign and verify SPDX 3 shortly. Leave your email below and we will tell you when it is ready.',
    }),
    unsupported: () => ({
      tone: 'neutral',
      title: `${formatLabel[o.format]} is not supported yet`,
      body: 'This tool verifies CycloneDX 1.x JSON, AI-SBOM and SPDX 2.x JSON.',
    }),
    malformed: () => ({
      tone: 'danger',
      title: 'This file could not be verified',
      body: 'The SBOM is not valid JSON or does not match its schema.',
    }),
  }
  return copy[o.tier]()
}

export const isValidTier = (tier: Tier) =>
  tier === 'registered' ||
  tier === 'provided' ||
  tier === 'demo' ||
  tier === 'self-asserted'
