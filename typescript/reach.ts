import { randomInt } from "node:crypto";
import { once } from "node:events";
import http from "node:http";
import { buffer } from "node:stream/consumers";
import tls from "node:tls";
import type { RelayListStore } from "./lists.ts";

const handshakeTimeout = 10_000;
const responseTimeout = 30_000;
const maxSends = 3;

type CoreRequest = { path: string; method?: string; headers?: Record<string, string>; body?: Uint8Array };

export function shuffled<T>(items: readonly T[]) {
  const order = [...items];
  for (let i = order.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [order[i], order[j]] = [order[j], order[i]];
  }
  return order;
}

/** Destroys the socket, which fails `result`, at the deadline or when the caller aborts. */
async function within<T>(milliseconds: number, signal: AbortSignal | undefined, socket: tls.TLSSocket, result: Promise<T>) {
  const stop = () => { socket.destroy(new Error("closed")); };
  const timer = setTimeout(stop, milliseconds);
  signal?.addEventListener("abort", stop);
  try {
    return await result;
  } catch (error) {
    socket.destroy();
    throw error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", stop);
  }
}

async function exchange(socket: tls.TLSSocket, url: URL, { method = "GET", headers, body }: CoreRequest) {
  const request = http.request({ method, path: url.pathname + url.search, createConnection: () => socket,
    headers: { ...headers, Host: url.host, Connection: "close" } });
  // A reset after the response headers also fails the body read below.
  request.on("error", () => {});
  request.end(body);
  const [response] = await once(request, "response") as [http.IncomingMessage];
  return { status: response.statusCode!, body: await buffer(response) };
}

/**
 * Sends one request to the core through the nodes, which pass its TLS through
 * unopened. A node gets 10 seconds to complete the TLS handshake. After that
 * the core has 30 seconds for a complete response; otherwise the same request
 * goes through another node, three in all. Any complete response is returned,
 * whatever its status. Rejects with `core_unreachable`.
 */
export async function coreRequest(store: RelayListStore, request: CoreRequest, signal?: AbortSignal) {
  if (!store.coreUrl) throw new Error("core_unreachable");
  const url = new URL(request.path, store.coreUrl);
  const dns = { host: url.hostname, port: Number(url.port) || 443 };
  const listed = shuffled(store.discoveryNodes?.nodes ?? []);
  // DNS names healthy nodes, so it comes before a long list of stalled ones can use up the
  // caller's time. The nodes of an expired list may all be gone, so there it comes first.
  const beforeDns = store.currentNodes ? 3 : 0;
  const routes = [...listed.slice(0, beforeDns), dns, ...listed.slice(beforeDns)];
  let sends = 0;
  for (const { host, port } of routes) {
    signal?.throwIfAborted();
    // Certificate checks use the server name, so only the core can complete this handshake.
    const socket = tls.connect({ host, port, servername: url.hostname, ALPNProtocols: ["http/1.1"] });
    socket.on("error", () => {});
    try {
      await within(handshakeTimeout, signal, socket, once(socket, "secureConnect"));
      sends++;
      return await within(responseTimeout, signal, socket, exchange(socket, url, request));
    } catch {
      if (sends === maxSends) break;
    }
  }
  signal?.throwIfAborted();
  throw new Error("core_unreachable");
}
