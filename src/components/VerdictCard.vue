<script setup lang="ts">
import {
  Download,
  Info,
  LoaderCircle,
  Printer,
  Shield,
  ShieldCheck,
  ShieldX,
  TriangleAlert,
} from '@lucide/vue'
import { computed } from 'vue'

import { useVerification } from '@/composables/useVerification'
import { downloadReport } from '@/report'
import { track } from '@/telemetry/telemetry'
import { formatLabel } from '@/verifier/detect'
import { describe, isValidTier, type Tone } from '@/verifier/tiers'

const { outcome, running, tooLarge, edited, sbomText, signatureText } =
  useVerification()

const copy = computed(() =>
  outcome.value ? describe(outcome.value) : undefined,
)

const toneClasses: Record<Tone, string> = {
  success: 'border-success-600/30 bg-success-50 text-success-600',
  warning: 'border-warning-600/30 bg-warning-50 text-warning-600',
  danger: 'border-danger-600/30 bg-danger-50 text-danger-600',
  neutral: 'border-border-200 bg-cloud-50 text-ink-600',
}

const icon = computed(() => {
  if (outcome.value?.problem) return TriangleAlert
  switch (copy.value?.tone) {
    case 'success':
      return ShieldCheck
    case 'danger':
      return ShieldX
    default:
      return Shield
  }
})

const keySourceLabel = {
  provided: 'Key you provided',
  registry: 'SecureSBOM key registry',
  embedded: 'Key embedded in the document',
}

const modeLabel = {
  'cyclonedx-embedded': 'Embedded (JSF)',
  'cyclonedx-detached': 'Detached (JSF)',
  'aibom-embedded': 'Embedded (metadata.sbomAuthorSignature)',
  'spdx-detached': 'Detached (base64)',
}

const editNote = computed(() => {
  if (!edited.value || !outcome.value) return undefined
  if (isValidTier(outcome.value.tier)) {
    return 'You edited the SBOM and the signature still holds: only formatting or key order changed. SecureSBOM canonicalizes JSON (RFC 8785) before signing, so layout does not matter but content does.'
  }
  if (outcome.value.tier === 'invalid') {
    return 'Your edit changed the content, so the signature no longer matches. This is exactly what a signature protects you from.'
  }
  return undefined
})

async function onDownload() {
  if (!outcome.value) return
  await downloadReport(outcome.value, sbomText.value, signatureText.value)
  track('report_downloaded', { format: 'json', tier: outcome.value.tier })
}

function onPrint() {
  track('report_downloaded', { format: 'print', tier: outcome.value?.tier })
  window.print()
}
</script>

<template>
  <section aria-live="polite" aria-label="Verification result">
    <div
      v-if="tooLarge"
      class="rounded-xl border border-border-200 bg-cloud-50 p-5 text-sm text-ink-600"
    >
      This SBOM is larger than 25 MB. Use the
      <a
        class="text-action-700 underline"
        href="https://github.com/shiftleftcyber/securesbom-verifier"
      >
        offline CLI
      </a>
      for very large files.
    </div>

    <div
      v-else-if="!outcome && !running"
      class="rounded-xl border border-border-200 bg-cloud-50 p-5"
    >
      <p class="text-sm font-semibold text-ink-800">No SBOM yet</p>
      <p class="mt-1 text-sm text-ink-600">
        Drop a signed SBOM, paste one into the editor, or try a sample below.
      </p>
    </div>

    <div
      v-else-if="running && !outcome"
      class="flex items-center gap-3 rounded-xl border border-border-200 bg-cloud-50 p-5 text-sm text-ink-600"
    >
      <LoaderCircle class="size-5 animate-spin" aria-hidden="true" />
      Loading the verifier and checking the signature…
    </div>

    <div
      v-else-if="outcome && copy"
      class="rounded-xl border p-5 transition-colors"
      :class="toneClasses[copy.tone]"
    >
      <div class="flex items-start gap-3">
        <component
          :is="icon"
          class="mt-0.5 size-7 shrink-0"
          aria-hidden="true"
        />
        <div class="min-w-0 flex-1">
          <h2 class="text-lg font-semibold text-ink-950">
            {{ copy.title }}
            <LoaderCircle
              v-if="running"
              class="ml-1 inline size-4 animate-spin text-ink-500"
              aria-label="Re-checking"
            />
          </h2>
          <p class="mt-1 text-sm text-ink-800">{{ copy.body }}</p>
        </div>
      </div>

      <p
        v-if="editNote"
        class="mt-4 flex gap-2 rounded-lg bg-white/70 p-3 text-sm text-ink-800"
      >
        <Info
          class="mt-0.5 size-4 shrink-0 text-action-600"
          aria-hidden="true"
        />
        {{ editNote }}
      </p>

      <dl class="mt-4 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
        <dt class="text-ink-600">Format</dt>
        <dd class="text-ink-950">
          {{ formatLabel[outcome.format] }} {{ outcome.specVersion }}
        </dd>
        <template v-if="outcome.mode">
          <dt class="text-ink-600">Signature</dt>
          <dd class="text-ink-950">{{ modeLabel[outcome.mode] }}</dd>
        </template>
        <template v-if="outcome.algorithm">
          <dt class="text-ink-600">Algorithm</dt>
          <dd class="text-ink-950">{{ outcome.algorithm }}</dd>
        </template>
        <template v-if="outcome.keySource">
          <dt class="text-ink-600">Key</dt>
          <dd class="text-ink-950">{{ keySourceLabel[outcome.keySource] }}</dd>
        </template>
        <template v-if="outcome.signer?.keyId">
          <dt class="text-ink-600">Key id</dt>
          <dd class="truncate font-mono text-xs leading-5 text-ink-950">
            {{ outcome.signer.keyId }}
          </dd>
        </template>
        <template v-if="outcome.keyLookup === 'hit'">
          <dt class="text-ink-600">Registry</dt>
          <dd class="text-ink-950">
            Public key fetched from the SecureSBOM key registry
          </dd>
        </template>
        <template
          v-if="
            outcome.detail && (outcome.tier === 'malformed' || outcome.problem)
          "
        >
          <dt class="text-ink-600">Details</dt>
          <dd class="break-words font-mono text-xs leading-5 text-ink-950">
            {{ outcome.detail }}
          </dd>
        </template>
      </dl>

      <div class="no-print mt-4 flex flex-wrap gap-2">
        <button
          type="button"
          class="inline-flex items-center gap-1.5 rounded-lg border border-border-200 bg-white px-3 py-1.5 text-sm font-medium text-ink-800 hover:bg-cloud-100"
          @click="onDownload"
        >
          <Download class="size-4" aria-hidden="true" />
          Download report
        </button>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 rounded-lg border border-border-200 bg-white px-3 py-1.5 text-sm font-medium text-ink-800 hover:bg-cloud-100"
          @click="onPrint"
        >
          <Printer class="size-4" aria-hidden="true" />
          Print or save as PDF
        </button>
      </div>
    </div>

    <p class="mt-3 text-xs text-ink-500">
      A valid signature proves integrity and origin, not that the SBOM is
      accurate or the software is safe.
    </p>
  </section>
</template>
