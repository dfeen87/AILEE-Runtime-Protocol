const {test}=require("node:test");
const assert=require("node:assert/strict");
const {readFileSync}=require("node:fs");
const {createHash}=require("node:crypto");
const path=require("node:path");
const {verifySnapshot,viewModel}=require("../web/observatory_v50/continuity.js");
const root=path.join(__dirname,"../web/observatory_v50/examples");
const pins=JSON.parse(readFileSync(path.join(root,"pins.json"),"utf8"));
const raw=name=>readFileSync(path.join(root,name+".json"),"utf8");
const digest=s=>createHash("sha256").update(s).digest("hex");
const canonical=d=>d===null||typeof d!=="object"?JSON.stringify(d):Array.isArray(d)?
  "["+d.map(canonical).join(",")+"]":"{"+Object.keys(d).sort().map(k=>JSON.stringify(k)+":"+canonical(d[k])).join(",")+"}";
test("progressing heartbeat and delayed L1 are distinct",async()=>{
  const m=viewModel(await verifySnapshot(raw("healthy-l1-lagging"),pins["healthy-l1-lagging"]));
  assert.equal(m.heartbeatTone,"good");assert.equal(m.continuityTone,"good");assert.equal(m.l1Tone,"warn");
  assert.equal(m.pendingAge,"101 logical ticks · ≥10 sample seconds");
  assert.equal(m.mainnetHeight,"Not qualified");
});
test("stalled continuity is not merely delayed settlement",async()=>{
  const m=viewModel(await verifySnapshot(raw("continuity-stalled"),pins["continuity-stalled"]));
  assert.equal(m.heartbeatTone,"bad");assert.equal(m.continuityTone,"bad");
  assert.match(m.heartbeat,/Stalled/i);
});
test("historical regtest proof survives reorg without claiming current inclusion",async()=>{
  const m=viewModel(await verifySnapshot(raw("regtest-reorg"),pins["regtest-reorg"]));
  assert.equal(m.currentAnchor,"No current qualified inclusion");
  assert.match(m.historicalAnchor,/regtest.*102/i);
  assert.match(m.reconciliation,/Reorg.*reconcil/i);
  const q=viewModel(await verifySnapshot(raw("regtest-requalified"),pins["regtest-requalified"]));
  assert.match(q.currentAnchor,/regtest.*105/i);assert.equal(q.mainnetHeight,"Not qualified");
});
test("refuse bad digest, noncanonical duplicate keys, and rehashed authority claims",async()=>{
  const text=raw("healthy-l1-lagging");
  await assert.rejects(verifySnapshot(text,"00".repeat(32)));
  const dup='{"qualification_only":true,'+text.slice(1);
  await assert.rejects(verifySnapshot(dup,digest(dup)));
  for(const field of ["settlement_verified","broadcast_authorized","live_heartbeat_proven","wall_clock_age_exact"]){
    const d=JSON.parse(text);d[field]=true;const modified=canonical(d);
    await assert.rejects(verifySnapshot(modified,digest(modified)));
  }
});
test("refuse fake mainnet height and inconsistent pending count even when rehashed",async()=>{
  const d=JSON.parse(raw("regtest-qualified"));d.last_verified_mainnet_anchor_height=102;
  let text=canonical(d);await assert.rejects(verifySnapshot(text,digest(text)));
  const e=JSON.parse(raw("healthy-l1-lagging"));e.pending.checkpoints_after_selection=99;
  text=canonical(e);await assert.rejects(verifySnapshot(text,digest(text)));
});
test("a qualified L1 label requires a current proof, even with a new digest",async()=>{
  const d=JSON.parse(raw("regtest-reorg"));
  d.l1_status="qualified_inclusion_under_pins";
  d.reorg_reconciliation_state="confirmation_qualified";
  const text=canonical(d);
  await assert.rejects(verifySnapshot(text,digest(text)));
});
