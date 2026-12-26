"use strict";
// Only these exact import-free, memory-free fixed modules may execute.
const {createHash} = require("node:crypto");
const modules = new Map([
  ["0061736d0100000001070160027f7f017f030201000707010361646400000a09010700200020016a0b", ["add", "f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba"]],
  ["0061736d0100000001070160027f7f017f03020100070701036d756c00000a09010700200020016c0b", ["mul", "887740eb3ee4bdebda9e3c13e06046464ae634f6e66cb537acb5fd2131ed2cf0"]],
]);
if (process.argv.length !== 4 || !/^[0-9a-f]{82}$/.test(process.argv[2]) ||
    !/^[0-9a-f]{16}$/.test(process.argv[3]) ||
    !/^(20|22|24|26)\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/.test(process.versions.node)) process.exit(1);
const entry = modules.get(process.argv[2]);
if (!entry) process.exit(1);
const wasm = Buffer.from(process.argv[2], "hex");
const input = Buffer.from(process.argv[3], "hex");
if (createHash("sha256").update(wasm).digest("hex") !== entry[1]) process.exit(1);
const mod = new WebAssembly.Module(wasm);
if (WebAssembly.Module.imports(mod).length !== 0) process.exit(1);
const descriptors = WebAssembly.Module.exports(mod);
if (descriptors.length !== 1 || descriptors[0].name !== entry[0] || descriptors[0].kind !== "function") process.exit(1);
const instance = new WebAssembly.Instance(mod, {});
const result = instance.exports[entry[0]](input.readInt32LE(0), input.readInt32LE(4));
const output = Buffer.alloc(4);
output.writeInt32LE(result);
process.stdout.write(Buffer.concat([output, Buffer.from(process.versions.node, "ascii")]));
