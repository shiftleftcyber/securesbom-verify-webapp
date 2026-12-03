<script setup lang="ts">
import { ArrowRight } from '@lucide/vue'
import { computed, onMounted, ref } from 'vue'

import { useVerification } from '@/composables/useVerification'
import { track } from '@/telemetry/telemetry'
import type { Tier } from '@/verifier/types'

interface Sample {
  id: string
  group: string
  title: string
  lesson: string
  expect: Tier
  tags: string[]
  keyId?: string
  files: { sbom: string; signature?: string; key?: string }
}

const emit = defineEmits<{ loaded: [] }>()
const { load, sampleId } = useVerification()

const samples = ref<Sample[]>([])
const error = ref('')
const loading = ref<string>()

const groups = computed(() => {
  const order = ['Signed SBOMs', 'Lessons', 'Demo key']
  const byGroup = new Map<string, Sample[]>()
  for (const s of samples.value) {
    byGroup.set(s.group, [...(byGroup.get(s.group) ?? []), s])
  }
  return order
    .filter((g) => byGroup.has(g))
    .map((g) => ({ name: g, samples: byGroup.get(g)! }))
})

const expectLabel: Partial<Record<Tier, string>> = {
  registered: 'Verified signer',
  demo: 'Demo key',
  'self-asserted': 'Self-asserted',
  invalid: 'Invalid',
  unsigned: 'Unsigned',
}

const expectClass: Partial<Record<Tier, string>> = {
  registered: 'bg-success-50 text-success-600',
  demo: 'bg-warning-50 text-warning-600',
  'self-asserted': 'bg-warning-50 text-warning-600',
  invalid: 'bg-danger-50 text-danger-600',
  unsigned: 'bg-cloud-100 text-ink-600',
}

const base = import.meta.env.BASE_URL
const fetchText = async (path: string) => {
  const res = await fetch(`${base}${path}`)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.text()
}

// The deploy pipeline publishes this site's own SBOM, signed with the
// ShiftLeftCyber production key, at a well-known path.
const OWN_SBOM =
  '.well-known/sbom/securesbom-verify-webapp.source.cdx.signed.json'

async function ownSbomSample(): Promise<Sample | undefined> {
  try {
    const res = await fetch(`${base}${OWN_SBOM}`, { method: 'HEAD' })
    if (!res.ok || !res.headers.get('content-type')?.includes('json')) {
      return undefined
    }
  } catch {
    return undefined
  }
  return {
    id: 'this-site',
    group: 'Signed SBOMs',
    title: 'This site’s own SBOM',
    lesson:
      'Generated and signed in CI on every release. Verify the tool you are using right now.',
    expect: 'registered',
    tags: ['CycloneDX', 'Dogfood'],
    files: { sbom: OWN_SBOM },
  }
}

onMounted(async () => {
  try {
    const [manifest, own] = await Promise.all([
      fetchText('samples/manifest.json').then(JSON.parse),
      ownSbomSample(),
    ])
    samples.value = own ? [own, ...manifest.samples] : manifest.samples
  } catch {
    error.value = 'Samples could not be loaded.'
  }
})

async function choose(sample: Sample) {
  loading.value = sample.id
  try {
    const [sbom, signature, key] = await Promise.all([
      fetchText(sample.files.sbom),
      sample.files.signature ? fetchText(sample.files.signature) : '',
      sample.files.key ? fetchText(sample.files.key) : '',
    ])
    track('sample_loaded', { sample_id: sample.id })
    load({ sbom, signature, key, keyId: sample.keyId }, 'sample', sample.id)
    emit('loaded')
  } finally {
    loading.value = undefined
  }
}
</script>

<template>
  <div>
    <p v-if="error" class="text-sm text-danger-600">{{ error }}</p>
    <div v-for="group in groups" :key="group.name" class="mt-6 first:mt-0">
      <h3 class="text-sm font-semibold uppercase tracking-wide text-ink-500">
        {{ group.name }}
      </h3>
      <div class="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <button
          v-for="sample in group.samples"
          :key="sample.id"
          type="button"
          class="group flex flex-col rounded-xl border bg-white p-4 text-left transition hover:border-action-600 hover:shadow-sm"
          :class="
            sampleId === sample.id
              ? 'border-action-600 ring-2 ring-action-50'
              : 'border-border-200'
          "
          :aria-busy="loading === sample.id"
          @click="choose(sample)"
        >
          <span class="flex items-start justify-between gap-2">
            <span class="font-semibold text-ink-950">{{ sample.title }}</span>
            <span
              v-if="expectLabel[sample.expect]"
              class="shrink-0 rounded-full px-2 py-0.5 text-xs font-medium"
              :class="expectClass[sample.expect]"
            >
              {{ expectLabel[sample.expect] }}
            </span>
          </span>
          <span class="mt-1.5 flex-1 text-sm text-ink-600">{{
            sample.lesson
          }}</span>
          <span class="mt-3 flex items-center justify-between">
            <span class="flex flex-wrap gap-1">
              <span
                v-for="tag in sample.tags"
                :key="tag"
                class="rounded bg-cloud-100 px-1.5 py-0.5 text-xs text-ink-600"
              >
                {{ tag }}
              </span>
            </span>
            <ArrowRight
              class="size-4 text-ink-500 transition group-hover:translate-x-0.5 group-hover:text-action-600"
              aria-hidden="true"
            />
          </span>
        </button>
      </div>
    </div>
  </div>
</template>
