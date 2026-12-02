<script setup lang="ts">
import { config } from '@/config'

const topics = [
  {
    title: 'Why sign an SBOM?',
    body: 'An SBOM is a claim about what is inside your software. Once it leaves your hands, anyone along the way can edit it. A signature lets the recipient check that it is unchanged and that it came from you.',
  },
  {
    title: 'Embedded or detached?',
    body: 'CycloneDX can carry its signature inside the document (JSF), so one file travels on its own. Detached signatures leave the SBOM byte-for-byte untouched and ship next to it. SPDX has no signature field, so it is always detached.',
  },
  {
    title: 'Why does reformatting not break it?',
    body: 'SecureSBOM canonicalizes JSON with RFC 8785 before signing: keys are sorted and whitespace removed. Pretty-printing or reordering keys keeps the signature valid. Changing any value breaks it.',
  },
  {
    title: 'Integrity is not identity',
    body: 'A valid signature only proves the SBOM matches some key. What matters is whose key. Keys registered with SecureSBOM are tied to an organisation; a key that travels inside the document, or the shared demo key, proves nothing about origin.',
  },
]
</script>

<template>
  <div>
    <div class="grid gap-4 sm:grid-cols-2">
      <article
        v-for="topic in topics"
        :key="topic.title"
        class="rounded-xl border border-border-200 bg-white p-5"
      >
        <h3 class="font-semibold text-ink-950">{{ topic.title }}</h3>
        <p class="mt-2 text-sm leading-6 text-ink-600">{{ topic.body }}</p>
      </article>
    </div>
    <p class="mt-4 text-sm text-ink-600">
      More in the
      <a :href="config.learnUrl" class="font-medium text-action-700 underline"
        >SecureSBOM guides</a
      >.
    </p>
  </div>
</template>
