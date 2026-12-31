"use strict";
const { chromium } = require("playwright");
const assert = require("node:assert/strict"), fs = require("node:fs"), path = require("node:path");
const { links, dest, mobile, expired } = JSON.parse(fs.readFileSync(0, "utf8"));
const catalog = require("../catalog.json");
const axe = fs.readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");
const viewport = mobile ? {width:375,height:812} : {width:1360,height:980};
const report = { viewport, scans:[], requests:[], errors:[], drivers:[], fileChoosers:0, external:[] };
let op, cu, browser;
const file = name => path.join(dest,name);
const action = name => op.locator('[data-do="'+name+'"]:visible').first();
async function context(role) {
  const ctx = await browser.newContext({viewport,isMobile:mobile,hasTouch:mobile,serviceWorkers:"block",reducedMotion:"reduce"});
  const page = await ctx.newPage();
  page.setDefaultTimeout(13000);
  page.on("pageerror", e => report.errors.push(e.message));
  page.on("filechooser", () => report.fileChoosers++);
  page.on("response", r => {
    if (r.status()>=400) report.errors.push([role,new URL(r.url()).pathname,r.status()]);
  });
  await ctx.route("**/*", r=>{
    const u = new URL(r.request().url());
    if (u.protocol === "blob:") return r.continue();
    if (u.origin !== new URL(links[role]).origin) {
      report.external.push(u.origin);
      return r.abort();
    }
    if (r.request().method()==="POST") report.requests.push([role,r.request().postDataJSON().action]);
    return r.continue();
  });
  await page.goto(links[role]);
  await page.locator("#title").waitFor();
  return page;
}
async function audit(page, name, screenshot=false) {
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),name+" overflow");
  if (!await page.evaluate(()=>!!window.axe)) await page.evaluate(axe);
  const violations = await page.evaluate(async()=> (await window.axe.run({
    runOnly:{type:"tag",values:["wcag2a","wcag2aa","wcag21a","wcag21aa","wcag22aa"]}
  })).violations.map(v=>[v.id,v.nodes.map(n=>[n.target,n.failureSummary])]));
  assert.deepEqual(violations,[],name+" "+JSON.stringify(violations));
  report.scans.push(name);
  if (screenshot) {
    await page.evaluate(()=>window.scrollTo(0,0));
    await page.screenshot({path:file(name+".png"),fullPage:true});
  }
}
async function commit(){
  await op.locator("#commit").click();
  await op.locator("#modal").waitFor({state:"hidden"});
}
async function save(id,name) {
  const download = cu.waitForEvent("download");
  await cu.locator("#"+id).click();
  await (await download).saveAs(file(name));
  return JSON.parse(fs.readFileSync(file(name)));
}
async function main(){
  browser=await chromium.launch((process.env.AILEE_TEST_CHROME ? {executablePath:process.env.AILEE_TEST_CHROME,headless:true} : {channel:"chrome",headless:true}));
  Object.assign(report,{chrome:browser.version(),playwright:require("playwright/package.json").version,axe:require("axe-core/package.json").version});
  op = await context("operator");
  cu = await context("customer");
  if(expired){
    await cu.locator("#title").filter({hasText:"Session expired"}).waitFor();
    await op.locator(".hero h2").filter({hasText:"Session ended"}).waitFor();
    await audit(cu,"expired-customer",true);
    await audit(op,"expired-operator",true);
    assert.equal(await cu.locator("#request,#release,#again").count(),0);
    await action("settings").click();
    await op.getByText(/Start a new case to offer work/).waitFor();
    assert.equal(await op.locator("#enable").count(),0);
    await audit(op,"expired-settings");
    await cu.reload();
    await op.reload();
    await cu.locator("#status").filter({hasText:"resume the same customer case"}).waitFor();
    await op.locator("#error").filter({hasText:"resume the same operator case"}).waitFor();
    assert.equal(await cu.locator("button:visible").count(),0);
    assert.equal(await op.locator("#end").isDisabled(),true);
    console.log("PASS reload without private fragments gives resume instructions without polling");
    assert.deepEqual(report.requests,[]);
    assert.deepEqual(report.errors,[]);
    assert.deepEqual(report.external,[]);
    fs.writeFileSync(file("browser.json"),JSON.stringify(report,null,2)+"\n");
    console.log("PASS clock-controlled expired cases, no offer, no submission");
    return;
  }
  await cu.getByText(/Waiting for your paired operator/).waitFor();
  assert(!new URL(cu.url()).hash && !new URL(op.url()).hash);
  await audit(cu,"waiting",true);
  await op.getByRole("heading",{name:"Operator readiness"}).waitFor();
  await op.getByText(/customer presence unknown/).waitFor();
  assert((await op.locator("body").innerText()).includes("Launcher manifest matched"));
  await audit(op,"off",true);
  assert(await action("settings").first().isVisible());
  await op.locator("#profile").click();
  await op.getByText(/These session keys/).waitFor();
  assert.equal(await op.locator('#modal [data-do="initialize"]').count(),0);
  await op.locator("#back").click();
  const setup=[];
  await action("settings").click();
  setup.push("open services");
  const names=["history","web","custody","reuse","collective"];
  assert.equal(await op.locator('[name="driver"]:checked').count(),0);
  await op.locator("#allChecks").press("Enter");
  setup.push("select all and set five checks");
  for (const name of names) assert(await op.locator("#"+name).isChecked());
  assert.equal(await op.locator("#destination").count(),0);
  assert.equal(await op.locator("#jobs").inputValue(),"5");
  assert.equal(report.requests.length,0);
  assert.equal(await op.locator("#budget").inputValue(),"262144");
  assert.equal(await op.locator("#limit").inputValue(),"262144");
  await audit(op,"offer",true);
  await op.locator("#enable").click();
  setup.push("review offer");
  await commit();
  setup.push("confirm offer");
  await op.getByText(/0\/5 reserved/).waitFor();
  await audit(op,"readiness",true);
  report.offerSetup=setup;
  assert.equal(setup.length,4);
  await action("inbox").click();
  await cu.locator("#request").waitFor();
  await action("pause").click();
  await commit();
  await cu.getByText("Offers paused",{exact:true}).waitFor();
  await audit(cu,"paused",true);
  await action("resume").click();
  await commit();
  await cu.locator("#request").waitFor();
  fs.writeFileSync(file(".disconnect"),"test");
  await cu.locator("#status").filter({hasText:"Offline"}).waitFor();
  assert.equal(await cu.locator("#request").count(),0);
  await audit(cu,"offline",true);
  fs.unlinkSync(file(".disconnect"));
  await cu.locator("#request").waitFor();
  assert.equal(await cu.locator("#consent").isChecked(),false);
  assert.equal(report.requests.filter(([role])=>role==="customer").length,0);
  console.log("PASS waiting, separate roles, scrubbed address bars, 4 offer controls, pause, resume, disconnect, reconnect without consent");
  for (const [i,name] of names.entries()) {
    const steps=[];
    if (i) await cu.locator("#again").click();
    await cu.locator("#driver").selectOption(name);
    steps.push("choose "+name);
    assert.equal(await cu.locator("#driver").inputValue(),name);
    await audit(cu,name+"-request",i===0);
    for (const step of ["request","release"]){
      const button=cu.locator("#"+step);
      await button.waitFor();
      assert(await button.isDisabled());
      const display=await cu.locator("#panel").textContent();
      for (const [k,h] of Object.entries(catalog[name].manifest.files)) {
        assert(display.includes(k+" (") && display.includes(h),k);
      }
      if(step==="release") await audit(cu,name+"-release",i===0);
      if(i===0){
        await cu.locator("#consent").focus();
        await cu.keyboard.press("Space");
        assert(await cu.locator("#consent").isChecked());
      } else await cu.locator("#consent").check();
      steps.push("consent "+step);
      if(i===0) await button.press("Enter");
      else await button.click();
      steps.push("submit "+step);
      if (step==="request") await action("inbox").click();
      const opAction=step==="release"?"run":"accept";
      await action(opAction).waitFor();
      if (i===0) await audit(op,opAction,true);
      await action(opAction).click();
      await commit();
    }
    await cu.locator("#receipt").waitFor();
    await audit(cu,name+"-result",i===0);
    assert.equal(await cu.locator("#optional").count(),0);
    const record=await save("receipt",name+".receipt.json");
    const derived=await save("report-json",name+".report.json");
    const pin=derived.provenance.request_pin;
    assert.equal(derived.redaction.profile,"shareable-redacted");
    assert.equal(derived.provenance.replayed_this_action,true);
    assert.equal(derived.provenance.native_report_commitment,catalog[name].native_report_commitment);
    assert.equal(derived.provenance.native_report_commitment,record[4].body.report);
    assert.equal(derived.generator.tool_version,"2.6.0");
    assert.equal(record[1].body.manifest.driver,name);
    assert.equal(steps.length,5);
    report.drivers.push({name,pin,steps,additional_new_request_click:i?1:0,optional_exports:2});
    console.log("PASS",name,steps.length,"core customer actions",derived.verdict.outcome);
    if(i===0){
      await action("activity").click();
      await action("save-"+pin).waitFor();
      assert.equal(await op.locator('[data-do^="replay-"]').count(),0);
      await audit(op,"operator-delivery",true);
      await action("inbox").click();
    }
  }
  assert.equal(report.fileChoosers,0);
  assert.equal(report.requests.length,27);
  assert.deepEqual(report.errors,[]);
  assert.deepEqual(report.external,[]);
  fs.writeFileSync(file("browser.json"),JSON.stringify(report,null,2)+"\n");
}
main().catch(async e=>{
  console.error(e.message,report.errors,report.external);
  if (cu) console.error((await cu.locator("main").innerText()).slice(0,250));
  if (op) console.error((await op.locator("main").innerText()).slice(0,450));
  process.exitCode=1;
}).finally(async()=>{if(browser) await browser.close()});
