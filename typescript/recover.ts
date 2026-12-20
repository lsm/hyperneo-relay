import { fetchCoreLists, fetchNodeLists } from "./connect.ts";
import type { RelayListStore } from "./lists.ts";
import { shuffled } from "./reach.ts";

const coreFallbackAfter = 30_000;
const retryAfter = 10_000;

type Options = { signal?: AbortSignal; open?: (url: string) => WebSocket };

function pause(milliseconds: number, signal: AbortSignal) {
  return new Promise<void>(resolve => {
    if (signal.aborted) return resolve();
    const done = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, milliseconds);
    signal.addEventListener("abort", done);
  });
}

/**
 * Resolves once the store holds an unexpired node list. A client that starts
 * without one asks its saved or embedded nodes in random order, 10 seconds
 * each. After 30 seconds it also asks the core. Both continue until either
 * supplies a valid list or the caller aborts.
 */
export async function recoverLists(store: RelayListStore, { signal, open }: Options = {}) {
  signal?.throwIfAborted();
  if (store.currentNodes) return;
  const finished = new AbortController();
  const stop = signal ? AbortSignal.any([signal, finished.signal]) : finished.signal;
  const { promise, resolve, reject } = Promise.withResolvers<void>();
  const abort = () => reject(signal!.reason);
  signal?.addEventListener("abort", abort);
  const unwatch = store.watchLists(() => { if (store.currentNodes) resolve(); });

  const askNodes = async () => {
    while (!stop.aborted) {
      for (const node of shuffled(store.discoveryNodes?.nodes ?? [])) {
        if (stop.aborted) return;
        await fetchNodeLists(store, node, { open, signal: stop }).catch(() => {});
      }
      await pause(retryAfter, stop);
    }
  };
  const askCore = async () => {
    await pause(coreFallbackAfter, stop);
    while (!stop.aborted) {
      await fetchCoreLists(store, stop).catch(() => {});
      await pause(retryAfter, stop);
    }
  };
  void askNodes();
  if (store.coreUrl) void askCore();
  try {
    await promise;
  } finally {
    unwatch();
    signal?.removeEventListener("abort", abort);
    finished.abort();
  }
}
