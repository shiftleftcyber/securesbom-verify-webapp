const EC_CURVES = new Set(['P-256', 'P-384', 'P-521'])

function toPem(der: ArrayBuffer): string {
  const bytes = new Uint8Array(der)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  const body =
    btoa(binary)
      .match(/.{1,64}/g)
      ?.join('\n') ?? ''
  return `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----\n`
}

/**
 * Converts a public JWK to PEM (SPKI) with WebCrypto. Only format conversion
 * happens here; signature checks stay in the verifier.
 */
export async function jwkToPem(jwk: JsonWebKey): Promise<string> {
  if (jwk.kty !== 'EC' || !jwk.crv || !EC_CURVES.has(jwk.crv)) {
    throw new Error('Only EC P-256, P-384 and P-521 JWKs are supported')
  }
  const key = await crypto.subtle.importKey(
    'jwk',
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
    { name: 'ECDSA', namedCurve: jwk.crv },
    true,
    ['verify'],
  )
  return toPem(await crypto.subtle.exportKey('spki', key))
}

export function looksLikePem(text: string): boolean {
  return /-----BEGIN PUBLIC KEY-----[\s\S]+-----END PUBLIC KEY-----/.test(text)
}

const KEY_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{2,127}$/

/** Guards what is sent to the registry: key ids are UUID-like tokens. */
export function isPlausibleKeyId(value: string): boolean {
  return KEY_ID.test(value.trim())
}
