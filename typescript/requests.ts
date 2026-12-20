import { createHash, createPublicKey, randomBytes, randomUUID, sign, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { coreClockSkew } from "./core.ts";
import type { RelayListStore } from "./lists.ts";
import { coreRequest } from "./reach.ts";

type Response = Awaited<ReturnType<typeof coreRequest>>;
type Redemption = {
  credential_id: string;
  r: string;
  signing_public_key: string;
  encryption_public_key: string;
  key_binding_signature: string;
  p_signature: string;
};
type PairReport = { record: string; at: number };
type Send = (signal?: AbortSignal) => Promise<Response>;

const now = () => Math.floor(Date.now() / 1000);
const hash = (body: Uint8Array) => createHash("sha256").update(body).digest();
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const json = (value: object) => Buffer.from(JSON.stringify(value));
const retryDelay = 5_000;
const signatureWindow = Number(coreClockSkew);

function fields({ body }: Response) {
  try {
    return JSON.parse(body.toString());
  } catch {
    return undefined;
  }
}

async function pause(ms: number, signal?: AbortSignal) {
  await delay(ms, undefined, { signal }).catch(error => {
    signal?.throwIfAborted();
    throw error;
  });
}

/** Endpoint-scoped core operations. Give each endpoint one client and one state directory. */
export class RelayCoreClient {
  readonly #store: RelayListStore;
  readonly #key: KeyObject;
  readonly #endpoint: string;
  readonly #directory: string;
  readonly #inFlight = new Map<string, Promise<void>>();
  readonly #signedThisSecond = new Set<string>();
  #lastSecond = -1;

  constructor(store: RelayListStore, signingKey: KeyObject, directory: string) {
    if (signingKey.type !== "private" || signingKey.asymmetricKeyType !== "ed25519") {
      throw new TypeError("Relay endpoint signing key must be an Ed25519 private key");
    }
    this.#store = store;
    this.#key = signingKey;
    const publicKey = createPublicKey(signingKey).export({ type: "spki", format: "der" }).subarray(-32);
    this.#endpoint = hex(hash(publicKey));
    this.#directory = join(directory, this.#endpoint, "pair-reports");
  }

  renewCertificate() { return this.#prepare("/v1/certificates", Buffer.alloc(0)); }
  /** Asks for the last certificate of the peer in each of up to 32 pairs. It says nothing about presence. */
  peerCertificates(credentialIds: Uint8Array[]) {
    return this.#prepare("/v1/peer-certificates", json({ credential_ids: credentialIds.map(hex) }));
  }
  issueJoinCredential(redemptionHash: Uint8Array) {
    return this.#prepare("/v1/join-credentials", json({ redemption_hash: hex(redemptionHash) }));
  }
  /** The reply carries the first send's `performance.now()`, which times P's pending windows across retries. */
  redeemJoinCredential(proof: Redemption) {
    const body = json(proof);
    let firstSentAt: number | undefined;
    return async (signal?: AbortSignal) => {
      const sentAt = firstSentAt ??= performance.now();
      return { ...await this.#post("/v1/join-credentials/redeem", body, signal), firstSentAt: sentAt };
    };
  }
  revoke(endpointId: Uint8Array) {
    return this.#prepare("/v1/revocations", json({ endpoint_id: hex(endpointId) }));
  }
  push(wireBody: Uint8Array) { return this.#prepare("/v1/push", Buffer.from(wireBody)); }
  takeNotifications() { return this.#prepare("/v1/notifications/take", randomBytes(16)); }
  registerAPNSToken(credentialId: Uint8Array, token: Uint8Array) {
    return this.#prepare("/v1/apns-tokens", json({ credential_id: hex(credentialId), token: hex(token) }));
  }

  /** Persists the active record before its first send. Resolves after core acknowledgement. */
  async reportPair(record: Uint8Array, signal?: AbortSignal) {
    if (record.length !== 224 || hex(record.subarray(32, 64)) !== this.#endpoint) {
      throw new Error("invalid_pair_record");
    }
    const file = join(this.#directory, hex(hash(record)) + ".json");
    if (!existsSync(file)) this.#save(file, { record: hex(record), at: now() });
    await this.#drain(file, signal);
  }

  /** Call on startup with the endpoint's lifetime signal to resume unacknowledged reports. */
  async resumePairReports(signal?: AbortSignal) {
    if (!existsSync(this.#directory)) return;
    await Promise.all(readdirSync(this.#directory).filter(name => name.endsWith(".json"))
      .map(name => this.#drain(join(this.#directory, name), signal)));
  }

  // A prepared operation owns one timestamp, signature and body across all its sends.
  #prepare(path: string, body: Buffer): Send {
    let prepared: { at: number; headers: Record<string, string> } | undefined;
    const input = path + ":" + hex(hash(body));
    return async signal => {
      signal?.throwIfAborted();
      while (!prepared) {
        prepared = this.#claimSignature(path, body, input);
        if (!prepared) await pause(1000 - Date.now() % 1000, signal);
      }
      const { at, headers } = prepared;
      for (;;) {
        const response = await this.#post(path, body, signal, headers);
        if (response.status !== 409 || fields(response)?.code !== "request_in_progress" || now() > at + signatureWindow) {
          return response;
        }
        await pause(retryDelay, signal);
      }
    };
  }

  #claimSignature(path: string, body: Buffer, input: string) {
    const at = now();
    if (at !== this.#lastSecond) {
      this.#lastSecond = at;
      this.#signedThisSecond.clear();
    }
    if (this.#signedThisSecond.has(input)) return;
    this.#signedThisSecond.add(input);
    return { at, headers: this.#sign(path, body, at) };
  }

  #sign(path: string, body: Buffer, at: number) {
    const time = Buffer.alloc(8);
    time.writeBigInt64BE(BigInt(at));
    const input = Buffer.concat([Buffer.from("relay-v1/request\0POST\0" + path + "\0"), time, hash(body)]);
    return { "Relay-Endpoint": this.#endpoint, "Relay-Time": String(at),
      "Relay-Signature": hex(sign(null, input, this.#key)) };
  }

  #post(path: string, body: Buffer, signal?: AbortSignal, headers?: Record<string, string>) {
    return coreRequest(this.#store, { method: "POST", path, body,
      headers: { "Content-Length": String(body.length), ...headers } }, signal);
  }

  #save(file: string, report: PairReport) {
    mkdirSync(this.#directory, { recursive: true, mode: 0o700 });
    const temp = join(this.#directory, "." + randomUUID());
    try {
      writeFileSync(temp, json(report), { mode: 0o600, flag: "wx", flush: true });
      renameSync(temp, file);
    } finally {
      rmSync(temp, { force: true });
    }
  }

  #drain(file: string, signal?: AbortSignal) {
    const current = this.#inFlight.get(file);
    if (current) return current;
    const running = this.#report(file, signal).finally(() => this.#inFlight.delete(file));
    this.#inFlight.set(file, running);
    return running;
  }

  async #report(file: string, signal?: AbortSignal) {
    const report: PairReport = JSON.parse(readFileSync(file, "utf8"));
    const body = json({ record: report.record });
    const path = "/v1/pairs";
    let stale = false;
    for (;;) {
      signal?.throwIfAborted();
      const at = now();
      if (at > report.at + signatureWindow || (stale && at !== report.at)) {
        report.at = at;
        this.#save(file, report);
      }
      const response = await this.#post(path, body, signal, this.#sign(path, body, report.at)).catch(error => {
        signal?.throwIfAborted();
        if (error instanceof Error && error.message === "core_unreachable") return;
        throw error;
      });
      const result = response && fields(response);
      if (response?.status === 200 && result?.type === "pair_active" && result.record === report.record) {
        rmSync(file);
        return;
      }
      const code = result?.code;
      if (response?.status === 403 &&
          (code === "revoked" || code === "pair_not_allowed" || code === "invalid_pair_signature")) {
        rmSync(file);
        throw new Error(code);
      }
      stale = response?.status === 401 && code === "stale_request";
      await pause(retryDelay, signal);
    }
  }
}
