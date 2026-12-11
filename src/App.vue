<script setup lang="ts">
import {
  Braces,
  ExternalLink,
  GitCompare,
  Lock,
  RotateCcw,
  Trash2,
} from '@lucide/vue'
import { computed, defineAsyncComponent, onMounted, ref, watch } from 'vue'

import ConsentBanner from '@/components/ConsentBanner.vue'
import CtaPanel from '@/components/CtaPanel.vue'
import InputPanel from '@/components/InputPanel.vue'
import LearnSection from '@/components/LearnSection.vue'
import NotifyForm from '@/components/NotifyForm.vue'
import SampleGallery from '@/components/SampleGallery.vue'
import VerdictCard from '@/components/VerdictCard.vue'
import { useVerification } from '@/composables/useVerification'
import { config, withUtm } from '@/config'
import { consentRequired, gaEnabled, reopenConsent } from '@/telemetry/ga'
import { warmUpVerifier } from '@/verifier/wasmClient'

// CodeMirror is the bulk of the bundle; load it after first paint.
const SbomEditor = defineAsyncComponent(
  () => import('@/components/SbomEditor.vue'),
)

const {
  sbomText,
  signatureText,
  keyText,
  keyIdText,
  original,
  edited,
  reset,
  clear,
  format,
} = useVerification()
const showDiff = ref(false)
const formatError = ref('')
const hasInput = computed(() =>
  Boolean(
    sbomText.value || signatureText.value || keyText.value || keyIdText.value,
  ),
)

// Any edit makes a stale "Not valid JSON" message misleading.
watch(sbomText, () => (formatError.value = ''))

function prettyPrint() {
  formatError.value = format() ? '' : 'Not valid JSON'
}

function clearAll() {
  clear()
  showDiff.value = false
  formatError.value = ''
}

const usageNotice = gaEnabled
  ? 'We collect anonymous usage statistics, never SBOM contents, and use Google Analytics to understand how people use this site.'
  : 'We collect anonymous usage statistics, never SBOM contents.'
const verifierSection = ref<HTMLElement>()

const scrollToVerifier = () =>
  verifierSection.value?.scrollIntoView({ behavior: 'smooth', block: 'start' })

onMounted(() => {
  // Start fetching the WASM verifier while the visitor reads the page.
  warmUpVerifier()
})
</script>

<template>
  <div class="min-h-screen bg-white">
    <header class="no-print border-b border-border-200">
      <div
        class="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-3"
      >
        <a href="/" class="flex items-center gap-2">
          <img src="/brand/shiftleftcyber-symbol.svg" alt="" class="size-7" />
          <span class="font-semibold text-ink-950">
            SecureSBOM <span class="text-action-600">Verify</span>
          </span>
        </a>
        <nav class="flex items-center gap-4 text-sm">
          <a
            href="#samples"
            class="hidden text-ink-600 hover:text-ink-950 sm:inline"
            >Samples</a
          >
          <a
            href="#learn"
            class="hidden text-ink-600 hover:text-ink-950 sm:inline"
            >Learn</a
          >
          <a
            :href="withUtm(config.signupUrl, 'header')"
            class="rounded-lg bg-ink-950 px-3 py-1.5 font-semibold text-white hover:bg-ink-800"
          >
            Sign SBOMs
          </a>
        </nav>
      </div>
    </header>

    <main>
      <section class="mx-auto max-w-6xl px-4 pt-10 pb-6">
        <h1 class="text-3xl font-bold tracking-tight text-ink-950 sm:text-4xl">
          Verify a signed SBOM
        </h1>
        <p class="mt-3 max-w-2xl text-ink-600">
          Check that a CycloneDX, AI-SBOM or SPDX document is intact and see who
          signed it. Then edit it and watch the signature break.
        </p>
        <p
          class="mt-3 inline-flex items-center gap-1.5 rounded-full bg-success-50 px-3 py-1 text-sm font-medium text-success-600"
        >
          <Lock class="size-4" aria-hidden="true" />
          Your SBOM never leaves your browser
        </p>
      </section>

      <section
        ref="verifierSection"
        class="mx-auto grid max-w-6xl scroll-mt-4 gap-6 px-4 pb-12 lg:grid-cols-[minmax(0,7fr)_minmax(0,5fr)]"
      >
        <div class="no-print min-w-0 space-y-4">
          <InputPanel />
          <div class="overflow-hidden rounded-xl border border-border-200">
            <div
              class="flex items-center justify-between gap-2 border-b border-border-200 bg-cloud-50 px-3 py-2"
            >
              <span class="text-xs font-semibold text-ink-600">
                SBOM
                <span
                  v-if="formatError"
                  class="ml-2 font-normal text-danger-600"
                  role="alert"
                  >{{ formatError }}</span
                >
              </span>
              <div class="flex items-center gap-1">
                <button
                  type="button"
                  :disabled="!sbomText.trim()"
                  class="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-ink-600 hover:bg-white disabled:opacity-40"
                  title="Pretty-print the JSON. The signature stays valid."
                  @click="prettyPrint"
                >
                  <Braces class="size-3.5" aria-hidden="true" />
                  Format
                </button>
                <button
                  type="button"
                  :disabled="!edited"
                  class="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-ink-600 hover:bg-white disabled:opacity-40"
                  :aria-pressed="showDiff"
                  @click="showDiff = !showDiff"
                >
                  <GitCompare class="size-3.5" aria-hidden="true" />
                  {{ showDiff ? 'Hide changes' : 'Show changes' }}
                </button>
                <button
                  type="button"
                  :disabled="!edited"
                  class="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-ink-600 hover:bg-white disabled:opacity-40"
                  @click="reset"
                >
                  <RotateCcw class="size-3.5" aria-hidden="true" />
                  Reset
                </button>
                <button
                  type="button"
                  :disabled="!hasInput"
                  class="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-ink-600 hover:bg-white disabled:opacity-40"
                  title="Clear the SBOM, signature, public key and key id"
                  @click="clearAll"
                >
                  <Trash2 class="size-3.5" aria-hidden="true" />
                  Clear all
                </button>
              </div>
            </div>
            <div class="h-[28rem]">
              <SbomEditor
                v-model="sbomText"
                :original="original.sbom"
                :show-diff="showDiff && edited"
                label="SBOM editor"
              />
            </div>
          </div>
        </div>

        <aside class="min-w-0 space-y-4 lg:sticky lg:top-4 lg:self-start">
          <VerdictCard />
          <div class="no-print">
            <CtaPanel />
          </div>
        </aside>
      </section>

      <section
        id="samples"
        class="no-print border-t border-border-200 bg-cloud-50"
      >
        <div class="mx-auto max-w-6xl px-4 py-12">
          <h2 class="text-2xl font-bold text-ink-950">Try a sample</h2>
          <p class="mt-2 max-w-2xl text-ink-600">
            Each sample teaches one thing about signed SBOMs. Load one, then
            edit it in the editor above.
          </p>
          <div class="mt-6">
            <SampleGallery @loaded="scrollToVerifier" />
          </div>
        </div>
      </section>

      <section id="learn" class="no-print mx-auto max-w-6xl px-4 py-12">
        <h2 class="text-2xl font-bold text-ink-950">Signing SBOMs, briefly</h2>
        <div class="mt-6">
          <LearnSection />
        </div>
      </section>

      <section class="no-print border-t border-border-200 bg-cloud-50">
        <div class="mx-auto grid max-w-6xl gap-8 px-4 py-12 md:grid-cols-2">
          <div>
            <h2 class="text-xl font-bold text-ink-950">What is next</h2>
            <p class="mt-2 text-sm text-ink-600">
              SPDX 3, signed attestations and digest verification are on the
              way.
            </p>
          </div>
          <NotifyForm />
        </div>
      </section>
    </main>

    <footer class="no-print border-t border-border-200">
      <div
        class="mx-auto flex max-w-6xl flex-col gap-3 px-4 py-8 text-sm text-ink-600 sm:flex-row sm:items-center sm:justify-between"
      >
        <div class="space-y-1">
          <p>
            Verification runs locally with the open-source
            <a :href="config.verifierRepoUrl" class="text-action-700 underline"
              >securesbom-verifier</a
            >.
          </p>
          <p>{{ usageNotice }}</p>
          <p
            v-if="config.privacyUrl || consentRequired"
            class="flex flex-wrap gap-x-4"
          >
            <a
              v-if="config.privacyUrl"
              :href="config.privacyUrl"
              class="text-action-700 underline"
              >Privacy</a
            >
            <button
              v-if="consentRequired"
              type="button"
              class="text-action-700 underline"
              @click="reopenConsent"
            >
              Analytics settings
            </button>
          </p>
        </div>
        <div class="flex gap-4">
          <a
            :href="config.repoUrl"
            class="inline-flex items-center gap-1 hover:text-ink-950"
          >
            Source <ExternalLink class="size-3.5" aria-hidden="true" />
          </a>
          <a
            href="https://shiftleftcyber.io"
            class="inline-flex items-center gap-1 hover:text-ink-950"
          >
            ShiftLeftCyber <ExternalLink class="size-3.5" aria-hidden="true" />
          </a>
        </div>
      </div>
    </footer>

    <ConsentBanner />
  </div>
</template>
