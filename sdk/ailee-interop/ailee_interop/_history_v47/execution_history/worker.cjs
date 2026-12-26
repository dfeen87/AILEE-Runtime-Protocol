// One pinned, import-free, memory-free module. Never accept arbitrary code.
"use strict";
const { createHash } = require("node:crypto");
// Buffer.from(..., "hex") alone accepts truncated and malformed strings.
if (
    process.argv.length !== 3 ||
    !/^[0-9a-f]{82}$/.test(process.argv[2]) ||
    !/^(20|22|24|26)\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/.test(process.versions.node)
) {
    process.exit(1);
}
const wasm = Buffer.from(process.argv[2], "hex");
// Read at most one byte beyond the fixed input; reject short or extra data.
const { readSync } = require("node:fs");
const input = Buffer.alloc(9);
let count = 0;
while (count < input.length) {
  const n = readSync(0, input, count, input.length - count, null);
  if (n === 0) break;
  count += n;
}
if (count !== 8) process.exit(1);
if (
    createHash("sha256").update(wasm).digest("hex") !==
        "f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba"
) {
    process.exit(1);
}
const moduleBytes = new WebAssembly.Module(wasm);
const instance = new WebAssembly.Instance(moduleBytes, {});
const result = instance.exports.add(input.readInt32LE(0), input.readInt32LE(4));
const output = Buffer.alloc(4);
output.writeInt32LE(result);
process.stdout.write(Buffer.concat([output, Buffer.from(process.versions.node, "ascii")]));
