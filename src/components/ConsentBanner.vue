<script setup lang="ts">
import { consent, consentRequired, setConsent } from '@/telemetry/ga'
</script>

<template>
  <div
    v-if="consentRequired && consent === 'unset'"
    class="no-print fixed inset-x-4 bottom-4 z-20 mx-auto max-w-xl rounded-xl border border-border-200 bg-white p-4 shadow-lg"
    role="dialog"
    aria-label="Analytics consent"
  >
    <p class="text-sm text-ink-800">
      May we use Google Analytics cookies to understand how this site is used?
      Your SBOMs are never sent anywhere either way.
    </p>
    <div class="mt-3 flex gap-2">
      <button
        type="button"
        class="rounded-lg bg-ink-950 px-3 py-1.5 text-sm font-semibold text-white hover:bg-ink-800"
        @click="setConsent('granted')"
      >
        Accept
      </button>
      <button
        type="button"
        class="rounded-lg border border-border-200 px-3 py-1.5 text-sm font-medium text-ink-800 hover:bg-cloud-100"
        @click="setConsent('denied')"
      >
        Decline
      </button>
    </div>
  </div>
</template>
