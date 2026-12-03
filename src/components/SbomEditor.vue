<script setup lang="ts">
import { json } from '@codemirror/lang-json'
import { unifiedMergeView } from '@codemirror/merge'
import { Compartment, EditorState } from '@codemirror/state'
import { basicSetup, EditorView } from 'codemirror'
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'

const props = defineProps<{
  modelValue: string
  original: string
  showDiff: boolean
  label: string
}>()
const emit = defineEmits<{ 'update:modelValue': [value: string] }>()

const host = ref<HTMLDivElement>()
const diff = new Compartment()
let view: EditorView | undefined

const diffExtension = () =>
  props.showDiff && props.original
    ? unifiedMergeView({
        original: props.original,
        mergeControls: false,
        highlightChanges: true,
        gutter: true,
      })
    : []

onMounted(() => {
  view = new EditorView({
    parent: host.value!,
    state: EditorState.create({
      doc: props.modelValue,
      extensions: [
        basicSetup,
        json(),
        EditorView.lineWrapping,
        EditorView.contentAttributes.of({ 'aria-label': props.label }),
        diff.of(diffExtension()),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            emit('update:modelValue', update.state.doc.toString())
          }
        }),
      ],
    }),
  })
})

watch(
  () => props.modelValue,
  (value) => {
    if (view && value !== view.state.doc.toString()) {
      view.dispatch({
        changes: { from: 0, to: view.state.doc.length, insert: value },
      })
    }
  },
)

watch(
  () => [props.showDiff, props.original],
  () => view?.dispatch({ effects: diff.reconfigure(diffExtension()) }),
)

onBeforeUnmount(() => view?.destroy())
</script>

<template>
  <div ref="host" class="h-full min-h-0 overflow-hidden" />
</template>
