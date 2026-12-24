# An app compiled to one executable

For changes to how the TypeScript SDK is packaged or loads its files. `setup.sh ts`
also compiles the TypeScript end with `bun build --compile`; nothing it loads can
come from the installed package.

```sh
.claude/skills/verify/scripts/setup.sh ts
run=.claude/skills/verify/scripts/run.sh
$run --e compiled --p compiled --mb 1
$run --e compiled --p ts --mb 1
```

Expect `PASS` from each. An end that cannot run the handshake stops or times out.
