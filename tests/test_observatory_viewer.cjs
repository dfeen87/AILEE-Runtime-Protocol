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
    return {textContent:"", hidden:true, children:[], value:"", handlers:{}, addEventListener(name,fn){this.handlers[name]=fn;},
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

const governedRaw = readFileSync(path.join(root,"artifacts/v39/phase39h2_governed_graph_sample.json"),"utf8");
function rehash(data, canonical) {
  data.integrity_sha256=createHash("sha256").update(canonical(data.payload)).digest("hex");
  return canonical(data)+"\n";
}
test("H2 viewer exposes separate domains, lifecycle and evidence classes", async()=>{
  const {elements,load}=environment();
  await load(governedRaw);
  assert.equal(elements.nodes.textContent,"541");
  assert.equal(elements.edges.textContent,"544");
  assert.equal(elements["domain-heartbeat"].textContent,"522 vertices");
  assert.equal(elements["domain-governance"].textContent,"15 vertices");
  assert.equal(elements["domain-observer"].textContent,"4 vertices");
  assert.equal(elements.lifecycle.children.length,4);
  assert.equal(elements.classes.children.length,6);
  assert.equal(elements.vertex.children.length,15);
  assert.equal(elements.governed.hidden,false);
  assert.match(elements["vertex-detail"].textContent,/RECORDED_CLAIM_NOT_INDEPENDENT_AUTHORIZATION/);
  await load(raw);
  assert.equal(elements.governed.hidden,true);
  assert.equal(elements.nodes.textContent,"522");
});
test("H2 denies self-consistent fabricated authority and dangling or duplicate graph links",async()=>{
  const {elements,canonical,load}=environment();
  for(const [mutate,message] of [
    [d=>d.payload.boundary.authority_independently_verified=true,/authority or settlement/],
    [d=>d.payload.graph.edges[543].target="missing",/Dangling/],
    [d=>d.payload.graph.edges[543]=d.payload.graph.edges[542],/classification/],
    [d=>d.payload.graph.edges[543].type="AUTHORIZED_BY",/Unsupported relationship/],
    [d=>d.payload.graph.nodes[540].commitment="0x"+"1".repeat(64),/Cross-run content mismatch/],
    [d=>d.payload.inputs.heartbeat.integrity_sha256="0".repeat(64),/Digest mismatch/],
    [d=>d.payload.graph.nodes[540].id=d.payload.graph.nodes[539].id,/duplicate vertex/],
    [d=>d.payload.graph.nodes[524].event="ATTACK",/Invalid recorded lifecycle/]
  ]){
    await load(governedRaw);
    const data=JSON.parse(governedRaw);mutate(data);
    await assert.rejects(load(rehash(data,canonical)),message);
    assert.equal(elements.results.hidden,true);
    assert.equal(elements.governed.hidden,true);
  }
});
test("H2 viewer refuses unsupported graph cross-run relationships and duplicate JSON keys",async()=>{
  const {canonical,load}=environment();
  const data=JSON.parse(governedRaw);
  const edge=data.payload.graph.edges.find(e=>e.type==="RECORDED_IN_EPOCH");
  edge.target="obs:run";
  await assert.rejects(load(rehash(data,canonical)),/Unsupported cross-run/);
  await assert.rejects(load(governedRaw.replace('{"integrity_sha256":','{"payload":null,"integrity_sha256":')),/Noncanonical/);
});
test("H2 explorer switches domains, filters and inspects adjacent edges",async()=>{
  const {elements,load}=environment();
  await load(governedRaw);
  elements.domain.value="obs";elements.domain.handlers.change();
  assert.equal(elements.vertex.children.length,4);
  elements.search.value="OBSERVATION_RECORD";elements.search.handlers.input();
  assert.equal(elements.vertex.children.length,2);
  elements.vertex.value="obs:record:2";elements.vertex.handlers.change();
  assert.match(elements["vertex-detail"].textContent,/obs:record:2/);
  assert.equal(elements.relationships.children.length,2);
  elements.search.value="no such vertex";elements.search.handlers.input();
  assert.equal(elements.vertex.children.length,0);
  assert.equal(elements.relationships.children.length,0);
});
