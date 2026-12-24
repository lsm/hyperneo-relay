import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

// Apps ship the SDK inside one executable. Needs Bun and `npm run build`.
test("one handshake runs inside a bun-compiled binary", t => {
  const out = mkdtempSync(join(tmpdir(), "relay-compiled-"));
  t.after(() => rmSync(out, { recursive: true, force: true }));
  writeFileSync(join(out, "main.js"), `
    import { generateKeyPairSync, randomBytes } from "node:crypto";
    import { beginSession, replySession } from ${JSON.stringify(join(import.meta.dirname, "dist/index.js"))};
    const [e, p] = [0, 1].map(() => {
      const { privateKey, publicKey } = generateKeyPairSync("x25519");
      return { seed: privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32),
        key: publicKey.export({ format: "der", type: "spki" }).subarray(-32) };
    });
    const pair = [0, 1, 2].map(() => randomBytes(32));
    const first = await beginSession({ pair, staticSeed: p.seed, peer: e.key });
    const reply = await replySession({ pair, staticSeed: e.seed, peer: p.key }, first.message1);
    const [sealed] = first.finish(reply.message2).seal(Buffer.from("hello"));
    console.log(reply.session.open(sealed).toString());
    process.exit(0);
  `);
  const binary = join(out, "handshake");
  execFileSync("bun", ["build", "--compile", join(out, "main.js"), "--outfile", binary], { cwd: out, stdio: "pipe" });
  assert.equal(execFileSync(binary, { cwd: out, encoding: "utf8", stdio: "pipe" }), "hello\n");
});
