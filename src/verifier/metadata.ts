import type { Detection } from './types'

/**
 * Structural, non-identifying facts about an SBOM (ADR 0001, D9). Never
 * includes component, product, supplier or author names, or document hashes.
 */
export interface SbomMetadata {
  format: string
  spec_version?: string
  size_bytes: number
  component_count: number
  dependency_count: number
  service_count: number
  ecosystems: Record<string, number>
  license_ids: string[]
  has_licenses: boolean
  generator_tools: { name: string; version?: string }[]
}

type Json = Record<string, unknown>
const isObject = (v: unknown): v is Json =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const asArray = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])

const MAX_LICENSE_IDS = 50
const MAX_TOOLS = 10
const SPDX_ID = /^[A-Za-z0-9.+-]{1,64}$/
const PURL_TYPE = /^pkg:([a-z0-9.+-]{1,32})\//i

function addEcosystem(ecosystems: Record<string, number>, purl: unknown) {
  if (typeof purl !== 'string') return
  const match = PURL_TYPE.exec(purl)
  if (!match) return
  const type = match[1].toLowerCase()
  ecosystems[type] = (ecosystems[type] ?? 0) + 1
}

function addLicense(ids: Set<string>, value: unknown) {
  if (typeof value !== 'string') return
  for (const token of value.split(/\s+(?:AND|OR|WITH)\s+|[()]/)) {
    const id = token.trim()
    if (id && SPDX_ID.test(id) && id !== 'NOASSERTION' && id !== 'NONE') {
      ids.add(id)
    }
  }
}

function tool(name: unknown, version: unknown) {
  if (typeof name !== 'string' || !name) return undefined
  return {
    name: name.slice(0, 64),
    version: typeof version === 'string' ? version.slice(0, 32) : undefined,
  }
}

function cycloneDX(doc: Json, out: SbomMetadata, licenses: Set<string>) {
  const walk = (components: unknown) => {
    for (const c of asArray(components)) {
      if (!isObject(c)) continue
      out.component_count++
      addEcosystem(out.ecosystems, c.purl)
      for (const l of asArray(c.licenses)) {
        if (!isObject(l)) continue
        if (isObject(l.license)) addLicense(licenses, l.license.id)
        addLicense(licenses, l.expression)
      }
      walk(c.components)
    }
  }
  walk(doc.components)
  out.dependency_count = asArray(doc.dependencies).length
  out.service_count = asArray(doc.services).length

  const metadata = isObject(doc.metadata) ? doc.metadata : {}
  const tools = metadata.tools
  const entries = Array.isArray(tools)
    ? tools
    : isObject(tools)
      ? [...asArray(tools.components), ...asArray(tools.services)]
      : []
  for (const t of entries) {
    if (!isObject(t)) continue
    const found = tool(t.name, t.version)
    if (found) out.generator_tools.push(found)
  }
}

function spdx2(doc: Json, out: SbomMetadata, licenses: Set<string>) {
  for (const p of asArray(doc.packages)) {
    if (!isObject(p)) continue
    out.component_count++
    addLicense(licenses, p.licenseConcluded)
    addLicense(licenses, p.licenseDeclared)
    for (const ref of asArray(p.externalRefs)) {
      if (isObject(ref) && ref.referenceType === 'purl') {
        addEcosystem(out.ecosystems, ref.referenceLocator)
      }
    }
  }
  out.dependency_count = asArray(doc.relationships).length

  const creationInfo = isObject(doc.creationInfo) ? doc.creationInfo : {}
  for (const creator of asArray(creationInfo.creators)) {
    if (typeof creator !== 'string' || !creator.startsWith('Tool:')) continue
    const value = creator.slice(5).trim()
    const match = /^(.*?)-(\d[\w.+-]*)$/.exec(value)
    const found = match ? tool(match[1], match[2]) : tool(value, undefined)
    if (found) out.generator_tools.push(found)
  }
}

function aibom(doc: Json, out: SbomMetadata) {
  out.component_count =
    asArray(doc.models).length + asArray(doc.datasets).length
}

export function extractMetadata(
  detection: Detection,
  sizeBytes: number,
): SbomMetadata {
  const out: SbomMetadata = {
    format: detection.format,
    spec_version: detection.specVersion,
    size_bytes: sizeBytes,
    component_count: 0,
    dependency_count: 0,
    service_count: 0,
    ecosystems: {},
    license_ids: [],
    has_licenses: false,
    generator_tools: [],
  }
  const doc = detection.doc
  if (!doc) return out

  const licenses = new Set<string>()
  if (detection.format === 'cyclonedx') cycloneDX(doc, out, licenses)
  else if (detection.format === 'spdx2') spdx2(doc, out, licenses)
  else if (detection.format === 'aibom') aibom(doc, out)

  out.license_ids = [...licenses].sort().slice(0, MAX_LICENSE_IDS)
  out.has_licenses = licenses.size > 0
  out.generator_tools = out.generator_tools.slice(0, MAX_TOOLS)
  return out
}
