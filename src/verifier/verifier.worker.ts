/// <reference lib="webworker" />
// Runs the securesbom-verifier WebAssembly build off the main thread.

import type { WasmRequest, WasmResponse } from './types'

declare const self: DedicatedWorkerGlobalScope & {
  Go: new () => {
    importObject: WebAssembly.Imports
    run(i: WebAssembly.Instance): Promise<void>
  }
  securesbomVerifier?: { verify(request: string): string; version: string }
}

export interface WorkerRequest {
  id: number
  request: WasmRequest
}

export type WorkerResponse =
  | { id: number; response: WasmResponse; version: string }
  | { id: number; error: string }

let ready: Promise<void> | undefined

async function load(): Promise<void> {
  const base = new URL(
    `${import.meta.env.BASE_URL}verifier/`,
    self.location.origin,
  )
  await import(/* @vite-ignore */ new URL('wasm_exec.js', base).href)
  const go = new self.Go()
  // The integrity check rejects a CDN response that is not the pinned build.
  const wasm = __VERIFIER_WASM__
    ? fetch(__VERIFIER_WASM__.url, { integrity: __VERIFIER_WASM__.integrity })
    : fetch(new URL('securesbom-verifier.wasm', base))
  const { instance } = await WebAssembly.instantiateStreaming(
    wasm,
    go.importObject,
  )
  void go.run(instance)
  if (!self.securesbomVerifier) {
    throw new Error('Verifier did not initialise')
  }
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const { id, request } = event.data
  try {
    ready ??= load()
    await ready
    const verifier = self.securesbomVerifier!
    const response = JSON.parse(
      verifier.verify(JSON.stringify(request)),
    ) as WasmResponse
    self.postMessage({
      id,
      response,
      version: verifier.version,
    } satisfies WorkerResponse)
  } catch (err) {
    ready = undefined
    self.postMessage({
      id,
      error: err instanceof Error ? err.message : 'Verifier failed to load',
    } satisfies WorkerResponse)
  }
}
