type Operation = "read" | "write" | "peer" | "local" | "seal" | "open";
type Handle = (operation: Operation | "openAt" | "close", input?: Uint8Array) => Uint8Array | null;
type Factory = (seed: Uint8Array, initiator: boolean, prologue: Uint8Array,
  peer: Uint8Array, psk: Uint8Array, ephemeral: Uint8Array) => Handle | null;
const empty = Buffer.alloc(0);
let factory: Promise<Factory> | undefined;

async function load(): Promise<Factory> {
  // Literal paths, so that `bun build --compile` and other bundlers pack both files. build-wasm.sh makes them.
  // @ts-ignore: untyped
  await import("./.build/wasm_exec.js");
  // @ts-ignore: untyped
  const { default: encoded } = await import("./.build/noise-wasm.js");
  const runtime = globalThis as typeof globalThis & {
    Go: new () => { importObject: Parameters<typeof WebAssembly.instantiate>[1]; run(instance: WebAssembly.Instance): Promise<void> };
    registerRelayNoise?: (factory: Factory) => void;
  };
  const go = new runtime.Go();
  const wasm = await WebAssembly.instantiate(Buffer.from(encoded as string, "base64"), go.importObject);
  return new Promise<Factory>((resolve, reject) => {
    runtime.registerRelayNoise = resolve;
    void go.run(wasm.instance).catch(reject);
  }).finally(() => { delete runtime.registerRelayNoise; });
}

export async function createNoise(options: {
  staticSeed: Uint8Array; initiator: boolean; body: Uint8Array; peer?: Uint8Array; psk?: Uint8Array;
}, ephemeral = empty) {
  const make = await (factory ??= load());
  const { staticSeed, initiator, body, peer = empty, psk = empty } = options;
  let handle = make(staticSeed, initiator, body, peer, psk, ephemeral);
  if (!handle) throw new Error("handshake_failed");
  return {
    run(operation: Operation, input?: Uint8Array) {
      const result = handle?.(operation, input);
      if (!result) throw new Error("handshake_failed");
      return Buffer.from(result);
    },
    tryOpenAt(frame: Uint8Array) {
      const result = handle?.("openAt", frame);
      return result ? Buffer.from(result) : undefined;
    },
    close() {
      handle?.("close");
      handle = null;
    },
  };
}
