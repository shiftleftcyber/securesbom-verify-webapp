<script setup lang="ts">
import { Mail } from '@lucide/vue'
import { ref } from 'vue'

import { submitLead } from '@/telemetry/telemetry'

const interestOptions = [
  { id: 'spdx3', label: 'SPDX 3 verification' },
  { id: 'attestations', label: 'Attestation verification' },
  { id: 'digests', label: 'Digest verification' },
  { id: 'signing_trial', label: 'A free SecureSBOM signing trial' },
]

const email = ref('')
const interests = ref<string[]>(['spdx3', 'attestations'])
const website = ref('')
const state = ref<'idle' | 'sending' | 'done' | 'error'>('idle')
const message = ref('')

async function submit() {
  if (!interests.value.length) {
    state.value = 'error'
    message.value = 'Pick at least one topic.'
    return
  }
  state.value = 'sending'
  try {
    await submitLead({
      email: email.value.trim(),
      interests: interests.value,
      website: website.value,
    })
    state.value = 'done'
  } catch (err) {
    state.value = 'error'
    message.value = err instanceof Error ? err.message : 'Something went wrong.'
  }
}
</script>

<template>
  <form class="space-y-3" @submit.prevent="submit">
    <p
      v-if="state === 'done'"
      class="rounded-lg bg-success-50 p-3 text-sm text-success-600"
      role="status"
    >
      Thanks, we will be in touch when it is ready.
    </p>
    <template v-else>
      <fieldset>
        <legend class="text-sm font-medium text-ink-800">Tell me about</legend>
        <div class="mt-2 grid gap-1.5 sm:grid-cols-2">
          <label
            v-for="option in interestOptions"
            :key="option.id"
            class="flex items-center gap-2 text-sm text-ink-600"
          >
            <input
              v-model="interests"
              type="checkbox"
              :value="option.id"
              class="size-4 rounded border-border-200 text-action-600"
            />
            {{ option.label }}
          </label>
        </div>
      </fieldset>
      <!-- Honeypot for bots; hidden from people and assistive technology. -->
      <input
        v-model="website"
        type="text"
        name="website"
        tabindex="-1"
        autocomplete="off"
        aria-hidden="true"
        class="absolute -left-[9999px] size-px opacity-0"
      />
      <div class="flex flex-col gap-2 sm:flex-row">
        <label class="sr-only" for="notify-email">Work email</label>
        <input
          id="notify-email"
          v-model="email"
          type="email"
          required
          autocomplete="email"
          placeholder="you@company.com"
          class="w-full rounded-lg border border-border-200 px-3 py-2 text-sm"
        />
        <button
          type="submit"
          :disabled="state === 'sending'"
          class="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-lg bg-ink-950 px-4 py-2 text-sm font-semibold text-white hover:bg-ink-800 disabled:opacity-60"
        >
          <Mail class="size-4" aria-hidden="true" />
          Notify me
        </button>
      </div>
      <p v-if="state === 'error'" class="text-sm text-danger-600" role="alert">
        {{ message }}
      </p>
      <p class="text-xs text-ink-500">
        We only use your email to tell you about these topics. Unsubscribe any
        time.
      </p>
    </template>
  </form>
</template>
