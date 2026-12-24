const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { execFileSync } = require("node:child_process");
const { createHash, webcrypto } = require("node:crypto");
const vm = require("node:vm");
const path = require("node:path");
const root = path.resolve(__dirname, "..");
const raw = execFileSync("python3", ["-c", [
  "import runpy,sys",
  "from scripts.observatory import build,canonical",
  "fixture=runpy.run_path('tests/test_observatory.py')",
  "sys.stdout.buffer.write(canonical(build(fixture['make_log'](),fixture['COMMIT'],fixture['TIME']))+b'\\n')"
].join("\n")], {cwd: root, encoding: "utf8", maxBuffer: 2_000_000});
const code = readFileSync(path.join(root, "web/observatory/observatory.js"), "utf8");

function environment() {
  const elements = {};
  function element() {
    return {textContent:"", hidden:true, children:[], addEventListener(){},
      replaceChildren(){this.children=[];}, append(item){this.children.push(item);}};
  }
  const document = {getElementById(id){return elements[id] ||= element();}, createElement: element};
  const context = vm.createContext({document, crypto: webcrypto, TextEncoder});
  vm.runInContext(code, context);
  const canonical = vm.runInContext("canonical", context);
  const load = vm.runInContext("load", context);
  return {elements, canonical, load: (text)=>load({size:Buffer.byteLength(text),text:async()=>text})};
}

test("viewer accepts canonical bundle without network access and displays bounded evidence", async () => {
  const {elements, load} = environment();
  await load(raw);
  assert.equal(elements.ticks.textContent, "500");
  assert.equal(elements.epochs.textContent, "10");
  assert.equal(elements.rows.children.length, 10);
  assert.equal(elements.results.hidden, false);
  assert.match(elements.status.textContent, /full replay verification requires the CLI/);
});

test("viewer rejects malformed, self-inconsistent and rehashed authority claims", async () => {
  const {canonical, load} = environment();
  await assert.rejects(load(raw.trim()), /Noncanonical/);
  const data = JSON.parse(raw);
  data.payload.boundary.on_chain_settled = true;
  await assert.rejects(load(canonical(data)+"\n"), /Digest mismatch/);
  data.integrity_sha256 = createHash("sha256").update(canonical(data.payload)).digest("hex");
  await assert.rejects(load(canonical(data)+"\n"), /authority or settlement/);
});
