import type { WasmRequest, WasmResponse } from './types'
import type { WorkerRequest, WorkerResponse } from './verifier.worker'

export type RunVerifier = (request: WasmRequest) => Promise<WasmResponse>

const TIMEOUT_MS = 20_000

let worker: Worker | undefined
let nextId = 0
const pending = new Map<
  number,
  {
    resolve: (r: WasmResponse) => void
    reject: (e: Error) => void
    timer: ReturnType<typeof setTimeout>
  }
>()

export let verifierVersion: string | undefined

function failAll(error: Error) {
  for (const { reject, timer } of pending.values()) {
    clearTimeout(timer)
    reject(error)
  }
  pending.clear()
}

function getWorker(): Worker {
  if (worker) return worker
  worker = new Worker(new URL('./verifier.worker.ts', import.meta.url), {
    type: 'module',
  })
  worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
    const entry = pending.get(event.data.id)
    if (!entry) return
    pending.delete(event.data.id)
    clearTimeout(entry.timer)
    if ('error' in event.data) {
      entry.reject(new Error(event.data.error))
    } else {
      verifierVersion = event.data.version
      entry.resolve(event.data.response)
    }
  }
  worker.onerror = (event) => {
    resetWorker()
    failAll(new Error(event.message || 'Verifier worker crashed'))
  }
  return worker
}

function resetWorker() {
  worker?.terminate()
  worker = undefined
}

/** Starts loading the WASM verifier before it is needed. */
export function warmUpVerifier(): void {
  getWorker()
}

/**
 * Runs one verification in the worker. A hung verification (for example a
 * pathological SBOM) terminates the worker; the next call starts a fresh one.
 */
export const runVerifier: RunVerifier = (request) =>
  new Promise((resolve, reject) => {
    const id = ++nextId
    const timer = setTimeout(() => {
      pending.delete(id)
      resetWorker()
      failAll(new Error('Verification timed out'))
      reject(new Error('Verification timed out'))
    }, TIMEOUT_MS)
    pending.set(id, { resolve, reject, timer })
    getWorker().postMessage({ id, request } satisfies WorkerRequest)
  })
