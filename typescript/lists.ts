import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { coreClockSkew, coreValidity, embeddedCoreKeys, openCoreObject, verifyCoreObject } from "./core.ts";

const nodeDomain = "relay-v1/node-list\0";
const revocationDomain = "relay-v1/revocations\0";
// A release embeds a signed snapshot here alongside its trusted core keys.
const embeddedNodeList = Buffer.from("", "hex");

type Version = { sequence: bigint; issuedAt: bigint };
type Options = { trusted?: readonly Uint8Array[]; snapshot?: Uint8Array; now?: () => number; coreUrl?: string };

function newer(candidate: Version, current?: Version) {
  return !current || candidate.sequence > current.sequence ||
    candidate.sequence === current.sequence && candidate.issuedAt > current.issuedAt;
}

function reader(body: Buffer) {
  let offset = 0;
  function take(length: number) {
    if (length > body.length - offset) throw new Error("malformed");
    const field = body.subarray(offset, offset + length);
    offset += length;
    return field;
  }
  return {
    take,
    id: (): Uint8Array => take(32),
    version: () => ({ sequence: take(8).readBigUInt64BE(), issuedAt: take(8).readBigInt64BE() }),
    u8: () => take(1)[0],
    u16: () => take(2).readUInt16BE(),
    u32: () => take(4).readUInt32BE(),
    done: () => { if (offset !== body.length) throw new Error("malformed"); },
  };
}

function validHost(host: string) {
  const name = host.replace(/\.$/, "");
  return name.length <= 253 && name.split(".").every(label =>
    /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label));
}

function decodeNodes(body: Buffer) {
  const read = reader(body);
  const version = read.version();
  const notAfter = read.take(8).readBigInt64BE();
  const nodes = [];
  const count = read.u16();
  for (let i = 0; i < count; i++) {
    const id = read.id();
    const signingKey = read.id();
    const host = read.take(read.u8()).toString("latin1");
    const port = read.u16();
    const linkPort = read.u16();
    if (!validHost(host) || !linkPort || linkPort === port) throw new Error("malformed");
    nodes.push({ id, signingKey, host, port, linkPort });
  }
  const quotas = Array.from({ length: read.u8() }, () => ({ class: read.u8(), maxConnections: read.u32() }));
  const keyCount = read.u8();
  if (keyCount < 1 || keyCount > 2) throw new Error("malformed");
  const coreLinkKeys = Array.from({ length: keyCount }, read.id);
  read.done();
  return { ...version, notAfter, nodes, quotas, coreLinkKeys };
}

function decodeRevocations(body: Buffer) {
  const read = reader(body);
  const version = read.version();
  function ids() {
    const count = read.u32();
    const fields = read.take(count * 32);
    return Array.from({ length: count }, (_, i): Uint8Array => fields.subarray(i * 32, (i + 1) * 32));
  }
  const endpointIds = ids();
  const credentialIds = ids();
  const accountTags = ids();
  read.done();
  return { ...version, endpointIds, credentialIds, accountTags };
}

function restore<T>(signed: Uint8Array | undefined, verify: (signed: Uint8Array) => T) {
  if (!signed?.length) return;
  try {
    return verify(signed);
  } catch (error) {
    if (!(error instanceof Error) ||
      !["malformed", "unknown_key", "bad_signature", "not_yet_valid"].includes(error.message)) throw error;
  }
}

/** Owns the signed-list cache in a caller-supplied, single-writer directory. */
export class RelayListStore {
  readonly coreUrl?: string;
  readonly #trusted: readonly Uint8Array[];
  readonly #now: () => number;
  readonly #directory: string;
  readonly #changes = new Set<() => void>();
  #nodes?: { wire: Buffer; body: Buffer; list: ReturnType<typeof decodeNodes> };
  #revocations?: { wire: Buffer; list: ReturnType<typeof decodeRevocations> };

  constructor(directory: string, { trusted = embeddedCoreKeys, snapshot = embeddedNodeList,
    now = () => Date.now() / 1000, coreUrl }: Options = {}) {
    if (coreUrl && new URL(coreUrl).protocol !== "https:") throw new TypeError("Relay core URL must use HTTPS");
    this.#directory = directory;
    this.coreUrl = coreUrl;
    this.#trusted = trusted.map(key => Buffer.from(key));
    this.#now = now;
    const embedded = restore(snapshot, signed => this.#verifyNodes(signed, true));
    const saved = restore(this.#read("nodes"), signed => this.#verifyNodes(signed, true));
    this.#nodes = saved && newer(saved.list, embedded?.list) ? saved : embedded;
    this.#revocations = restore(this.#read("revocations"), signed => this.#verifyRevocations(signed));
  }

  get currentNodes() {
    if (this.#nodes && !coreValidity(nodeDomain, this.#nodes.body, this.#now())) return this.discoveryNodes;
  }

  get secondsUntilNodeExpiry() {
    return this.#nodes ? Number(this.#nodes.list.notAfter + coreClockSkew) - this.#now() : -Infinity;
  }

  get needsNodeRefresh() {
    return !!this.#nodes && Number(this.#nodes.list.notAfter) - this.#now() < 3_600;
  }

  watchLists(onChange: () => void) {
    this.#changes.add(onChange);
    return () => { this.#changes.delete(onChange); };
  }

  /** May contain expired entries. Use only to find nodes and verify their challenges. */
  get discoveryNodes() {
    return this.#nodes && structuredClone(this.#nodes.list);
  }

  updateNodes(signed: Uint8Array) {
    const checked = this.#verifyNodes(signed, false);
    if (!newer(checked.list, this.#nodes?.list)) return false;
    this.#save("nodes", checked.wire);
    this.#nodes = checked;
    for (const onChange of this.#changes) onChange();
    return true;
  }

  updateRevocations(signed: Uint8Array) {
    const checked = this.#verifyRevocations(signed);
    if (!newer(checked.list, this.#revocations?.list)) return false;
    this.#save("revocations", checked.wire);
    this.#revocations = checked;
    for (const onChange of this.#changes) onChange();
    return true;
  }

  /** The versions a client announces in `hello`; zero when it holds no list. */
  get versions() {
    const nodes = this.#nodes?.list;
    return { sequence: nodes?.sequence ?? 0n, issuedAt: nodes?.issuedAt ?? 0n,
      revocationSequence: this.#revocations?.list.sequence ?? 0n };
  }

  /** The signed lists to answer `get_lists`. An expired node list is left out, since peers reject it. */
  get signedLists() {
    return { nodes: this.currentNodes && this.#nodes?.wire, revocations: this.#revocations?.wire };
  }

  /** The store's clock in Unix seconds. */
  get now() { return this.#now(); }

  /** Returns the certificate's body once its core signatures, validity and endpoint ID are verified. */
  verifyCertificate(certificate: Uint8Array) {
    const body = Buffer.from(verifyCoreObject("relay-v1/endpoint-cert\0", certificate, this.#now(), this.#trusted));
    if (!createHash("sha256").update(body.subarray(32, 64)).digest().equals(body.subarray(0, 32))) {
      throw new Error("identity");
    }
    return body;
  }

  /** Returns a pending pair ticket's body once its core signatures and validity are verified. */
  verifyTicket(ticket: Uint8Array) {
    return Buffer.from(verifyCoreObject("relay-v1/pending\0", ticket, this.#now(), this.#trusted));
  }

  /** Returns the revocations that can be used with a verified endpoint certificate. */
  revocationsFor(certificate: Uint8Array) {
    const body = this.verifyCertificate(certificate);
    if (!this.#revocations || this.#revocations.list.sequence < body.readBigUInt64BE(145)) {
      throw new Error("lists_required");
    }
    return structuredClone(this.#revocations.list);
  }

  #verifyNodes(signed: Uint8Array, allowExpired: boolean) {
    const body = openCoreObject(nodeDomain, signed, this.#trusted);
    const invalid = coreValidity(nodeDomain, body, this.#now());
    if (invalid && !(allowExpired && invalid === "expired")) throw new Error(invalid);
    return { wire: Buffer.from(signed), body, list: decodeNodes(body) };
  }

  #verifyRevocations(signed: Uint8Array) {
    const wire = Buffer.from(signed);
    return { wire, list: decodeRevocations(openCoreObject(revocationDomain, wire, this.#trusted)) };
  }

  #read(name: string) {
    try {
      return readFileSync(join(this.#directory, name));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
  }

  #save(name: string, signed: Uint8Array) {
    mkdirSync(this.#directory, { recursive: true, mode: 0o700 });
    const file = join(this.#directory, `.update-${randomUUID()}`);
    try {
      writeFileSync(file, signed, { flag: "wx", mode: 0o600 });
      renameSync(file, join(this.#directory, name));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") rmSync(file, { force: true });
      throw error;
    }
  }
}
