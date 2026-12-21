<script setup lang="ts">
import { ArrowRight, Sparkles } from '@lucide/vue'
import { computed } from 'vue'

import { useVerification } from '@/composables/useVerification'
import { config, withUtm } from '@/config'
import { track } from '@/telemetry/telemetry'

const { outcome } = useVerification()

/** Contextual pitch: strongest where the visitor just saw a problem. */
const pitch = computed(() => {
  switch (outcome.value?.tier) {
    case 'unsigned':
      return {
        id: 'unsigned',
        title: 'Sign your SBOMs before you share them',
        body: 'SecureSBOM signs CycloneDX, SPDX and AI-SBOMs with keys held in Google Cloud KMS, from your CI pipeline or API.',
      }
    case 'invalid':
      return {
        id: 'invalid',
        title: 'This is what signing catches',
        body: 'Signed SBOMs make tampering visible to everyone downstream. Start signing yours with SecureSBOM.',
      }
    case 'demo':
    case 'self-asserted':
      return {
        id: outcome.value.tier,
        title: 'Prove who signed it',
        body: 'A registered SecureSBOM key lets anyone verify that the SBOM came from your organisation, not just that it is intact.',
      }
    default:
      return {
        id: 'default',
        title: 'Sign SBOMs your customers can verify',
        body: 'Verifying here is free. Signing is a paid SecureSBOM plan, with keys registered to your organisation so verifiers see who signed.',
      }
  }
})

const href = computed(() => withUtm(config.signupUrl, `cta-${pitch.value.id}`))

function onClick() {
  track('cta_click', { cta_id: pitch.value.id, tier: outcome.value?.tier })
}
</script>

<template>
  <div class="rounded-xl bg-ink-950 p-6 text-white">
    <Sparkles class="size-5 text-action-600" aria-hidden="true" />
    <h2 class="mt-2 text-lg font-semibold">{{ pitch.title }}</h2>
    <p class="mt-1 text-sm text-cloud-100/80">{{ pitch.body }}</p>
    <a
      :href="href"
      class="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-action-600 px-4 py-2 text-sm font-semibold text-white hover:bg-action-700"
      @click="onClick"
    >
      Set up SBOM signing
      <ArrowRight class="size-4" aria-hidden="true" />
    </a>
  </div>
</template>
