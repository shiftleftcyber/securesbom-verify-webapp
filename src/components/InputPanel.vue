<script setup lang="ts">
import { FileUp, KeyRound, Upload, X } from '@lucide/vue'
import { ref } from 'vue'

import { useVerification } from '@/composables/useVerification'
import { config } from '@/config'
import { classifyFile } from '@/verifier/detect'

const { sbomText, signatureText, keyText, keyIdText, setInput, load } =
  useVerification()

const dragging = ref(false)
const fileInput = ref<HTMLInputElement>()
const notice = ref('')

async function readFiles(files: FileList | File[]) {
  notice.value = ''
  const list = [...files]
  const loaded = { sbom: '', signature: '', key: '' }
  for (const file of list) {
    if (file.size > config.maxSbomBytes) {
      notice.value = `${file.name} is larger than 25 MB.`
      continue
    }
    const text = await file.text()
    const kind = classifyFile(text, file.name)
    loaded[kind] = text
  }
  if (loaded.sbom) {
    load(
      {
        sbom: loaded.sbom,
        signature: loaded.signature,
        key: loaded.key,
        keyId: keyIdText.value,
      },
      'upload',
    )
  } else {
    if (loaded.signature) setInput('signature', loaded.signature, 'upload')
    if (loaded.key) setInput('key', loaded.key, 'upload')
  }
}

function onDrop(event: DragEvent) {
  dragging.value = false
  if (event.dataTransfer?.files.length) void readFiles(event.dataTransfer.files)
}

function onPick(event: Event) {
  const input = event.target as HTMLInputElement
  if (input.files?.length) void readFiles(input.files)
  input.value = ''
}

function onPaste(slot: 'signature' | 'key', event: Event) {
  setInput(slot, (event.target as HTMLTextAreaElement).value, 'paste')
}
</script>

<template>
  <div class="space-y-4">
    <div
      class="flex flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed px-4 py-6 text-center transition-colors"
      :class="
        dragging
          ? 'border-action-600 bg-action-50'
          : 'border-border-200 bg-cloud-50 hover:border-action-600'
      "
      @dragover.prevent="dragging = true"
      @dragleave="dragging = false"
      @drop.prevent="onDrop"
    >
      <Upload class="size-6 text-action-600" aria-hidden="true" />
      <p class="text-sm font-medium text-ink-800">
        Drop your SBOM, signature and public key here
      </p>
      <p class="text-xs text-ink-500">
        Files are read in your browser. Nothing is uploaded.
      </p>
      <button
        type="button"
        class="mt-1 inline-flex items-center gap-1.5 rounded-lg border border-border-200 bg-white px-3 py-1.5 text-sm font-medium text-ink-800 shadow-xs hover:bg-cloud-100"
        @click="fileInput?.click()"
      >
        <FileUp class="size-4" aria-hidden="true" />
        Choose files
      </button>
      <input
        ref="fileInput"
        type="file"
        multiple
        class="sr-only"
        accept=".json,.sig,.pem,.jwk,.txt,application/json"
        @change="onPick"
      />
      <p v-if="notice" class="text-xs text-danger-600" role="alert">
        {{ notice }}
      </p>
    </div>

    <div class="grid gap-3 sm:grid-cols-2">
      <label class="block">
        <span
          class="flex items-center justify-between text-xs font-semibold text-ink-600"
        >
          Detached signature
          <button
            v-if="signatureText"
            type="button"
            class="text-ink-500 hover:text-ink-800"
            aria-label="Remove signature"
            @click="setInput('signature', '', 'paste')"
          >
            <X class="size-3.5" />
          </button>
        </span>
        <textarea
          :value="signatureText"
          rows="3"
          spellcheck="false"
          placeholder="JSF signature object (CycloneDX) or base64 signature (SPDX)"
          class="mt-1 w-full resize-y rounded-lg border border-border-200 px-2.5 py-2 font-mono text-xs text-ink-800 placeholder:font-sans placeholder:text-ink-500"
          @change="onPaste('signature', $event)"
        />
      </label>

      <div class="space-y-2">
        <label class="block">
          <span
            class="flex items-center justify-between text-xs font-semibold text-ink-600"
          >
            Public key
            <button
              v-if="keyText"
              type="button"
              class="text-ink-500 hover:text-ink-800"
              aria-label="Remove public key"
              @click="setInput('key', '', 'paste')"
            >
              <X class="size-3.5" />
            </button>
          </span>
          <textarea
            :value="keyText"
            rows="2"
            spellcheck="false"
            placeholder="PEM or JWK (optional)"
            class="mt-1 w-full resize-y rounded-lg border border-border-200 px-2.5 py-2 font-mono text-xs text-ink-800 placeholder:font-sans placeholder:text-ink-500"
            @change="onPaste('key', $event)"
          />
        </label>
        <label class="flex items-center gap-2">
          <KeyRound class="size-4 shrink-0 text-ink-500" aria-hidden="true" />
          <span class="sr-only">SecureSBOM key id</span>
          <input
            v-model.lazy="keyIdText"
            type="text"
            spellcheck="false"
            placeholder="or SecureSBOM key id"
            class="w-full rounded-lg border border-border-200 px-2.5 py-1.5 font-mono text-xs text-ink-800 placeholder:font-sans placeholder:text-ink-500"
          />
        </label>
      </div>
    </div>
    <p v-if="!sbomText" class="text-xs text-ink-500">
      You can also paste an SBOM straight into the editor.
    </p>
  </div>
</template>
