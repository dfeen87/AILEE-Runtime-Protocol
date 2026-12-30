"use strict";
// Exercises the actual shell entry point, native journal, separate browser roles and CLI.
const { chromium } = require("playwright"),
  assert = require("node:assert/strict"),
  fs = require("node:fs"),
  path = require("node:path"),
  cp = require("node:child_process"),
  { once } = require("node:events"),
  { performance } = require("node:perf_hooks");
const axe = fs.readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");
const base = path.resolve(__dirname, ".."),
  exe = path.join(base, "ailee-verify");
const input = JSON.parse(fs.readFileSync(0, "utf8")),
  { dest, root, address, observation } = input;
const mobile = !!input.mobile,
  viewport = mobile
    ? { width: 375, height: 812 }
    : { width: 1440, height: 1024 };
fs.mkdirSync(dest, { recursive: true });
const report = {
  viewport,
  scans: [],
  errors: [],
  external: [],
  decisions: [],
  checks: [],
  times_ms: {},
  drivers: [],
  origins: "loopback only",
};
const clock = () => performance.now();
const durations = (key, start) =>
  (report.times_ms[key] ??= []).push(Math.round((clock() - start) * 10) / 10);
const record = (k) => {
  report.checks.push(k);
  console.log("PASS", k);
};
let proc, browser, op, cu, links;
function cli(...args) {
  return JSON.parse(
    cp.execFileSync(exe, args, {
      env: { ...process.env, AILEE_HOME: path.join(root, "native") },
    }),
  );
}
const state = () => cli("control", "status", "--case", root);
async function launch() {
  let start = clock();
  proc = cp.spawn(exe, ["window", "--case", root, "--no-open"], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  let buf = "";
  await new Promise((resolve, reject) => {
    let timer = setTimeout(() => reject(new Error("launch timeout")), 12000);
    proc.stdout.on("data", (b) => {
      buf += b;
      if (buf.includes("customer http")) {
        clearTimeout(timer);
        resolve();
      }
    });
    proc.once("exit", () => {
      clearTimeout(timer);
      reject(new Error("launch failed"));
    });
  });
  durations("launch_to_links", start);
  links = Object.fromEntries(
    [
      ...buf.matchAll(
        /(operator|customer) (http:\/\/127\.0\.0\.1:\d+\/#[a-f0-9]{64})/g,
      ),
    ].map((x) => [x[1], x[2]]),
  );
  assert(
    links.operator &&
      links.customer &&
      new URL(links.operator).origin !== new URL(links.customer).origin,
  );
}
async function stop(signal) {
  const finished = once(proc, "exit"),
    t = clock();
  if (signal) proc.kill(signal);
  else {
    await op.locator('[data-do="stop"]:visible').click();
    await commit();
    await op.getByText("Session stopped").waitFor();
  }
  assert.deepEqual(await finished, [0, null]);
  durations("shutdown", t);
  proc = null;
  assert(!fs.existsSync(path.join(root, ".control-session")));
  for (let url of Object.values(links))
    await assert.rejects(fetch(new URL(url).origin + "/state"));
  for (let p of [op, cu]) if (p) await p.context().close();
}
async function open(role) {
  const url = links[role],
    ctx = await browser.newContext({
      viewport,
      isMobile: mobile,
      hasTouch: mobile,
      serviceWorkers: "block",
      reducedMotion: "reduce",
    });
  const p = await ctx.newPage();
  p.setDefaultTimeout(10000);
  p.on("pageerror", (e) => report.errors.push(e.message));
  p.on("response", (r) => {
    if (r.status() >= 400)
      report.errors.push(new URL(r.url()).pathname + " " + r.status());
  });
  p.on("filechooser", () => report.errors.push("unexpected file selection"));
  await ctx.route("**/*", (r) => {
    const u = new URL(r.request().url());
    if (u.protocol === "blob:") return r.continue();
    if (
      u.origin !== new URL(url).origin ||
      !/^\/(state|refresh|favicon.ico|decision|(receipt|report)\/[0-9a-f]{64}|(center|free|report)\.(js|css))?$/.test(
        u.pathname,
      )
    ) {
      report.external.push(u.pathname);
      return r.abort();
    }
    if (r.request().method() === "POST")
      report.decisions.push([role, r.request().postDataJSON().action]);
    return r.continue();
  });
  const t = clock();
  await p.goto(url);
  await p.locator("#title").waitFor();
  durations(role + "_open_to_title", t);
  return p;
}
async function audit(step, photo = false, opPage = op) {
  assert(
    await opPage.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
    step + " overflow",
  );
  if (!(await opPage.evaluate(() => !!window.axe))) await opPage.evaluate(axe);
  let violations = await opPage.evaluate(async () =>
    (
      await window.axe.run({
        runOnly: {
          type: "tag",
          values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"],
        },
      })
    ).violations.map((v) => [
      v.id,
      v.nodes.map((n) => [n.target, n.failureSummary]),
    ]),
  );
  assert.deepEqual(violations, [], step + " " + JSON.stringify(violations));
  report.scans.push(step);
  if (photo) {
    await opPage.evaluate(() => window.scrollTo(0, 0));
    await opPage.screenshot({
      path: path.join(dest, step + ".png"),
      fullPage: true,
    });
  }
}
const action = (k) => op.locator('[data-do="' + k + '"]:visible').first();
const go = async (k) => {
  await action(k).click();
};
async function commit() {
  await op.locator("#commit").click();
  await op.locator("#modal").waitFor({ state: "hidden" });
}
async function approve(k) {
  await cu.locator("#" + k).waitFor();
  assert(await cu.locator("#" + k).isDisabled());
  await cu.locator("#consent").check();
  await cu.locator("#" + k).click();
}
async function start() {
  await launch();
  op = await open("operator");
  cu = await open("customer");
}
async function run() {
  browser = await chromium.launch({ channel: "chrome", headless: true });
  report.browser = browser.version();
  report.playwright = require("playwright/package.json").version;
  report.axe = require("axe-core/package.json").version;
  await start();
  if (observation) {
    await go("settings");
    await go("observe");
    await op.locator("#obs").fill(JSON.stringify(observation));
    await commit();
    await op.getByText("External record · payment unverified").waitFor();
    const snap = state();
    assert.deepEqual(snap.observation, observation);
    assert(!snap.payment_verified && !snap.earnings_verified);
    await op.locator("#notice").waitFor({ state: "hidden" });
    await audit("tip-observed", true);
    record("external observation displayed as unverified");
    await stop();
    return;
  }
  if (input.exceptions) {
    await go("settings");
    await op.locator("#web").check();
    await op.locator("#enable").click();
    await commit();
    await approve("request");
    await go("inbox");
    await go("decline");
    await commit();
    await cu.locator("#again").waitFor();
    assert.equal(state().reserved, 0);
    await cu.locator("#again").click();
    await approve("request");
    await go("accept");
    await commit();
    await approve("release");
    await action("run").waitFor();
    await go("cancel");
    await commit();
    await cu.getByRole("heading",{name:"Request declined",exact:true}).waitFor();
    await cu.locator(".ev-report").waitFor();
    assert((await cu.locator(".ev-report").innerText()).includes("No native verification result"));
    assert.equal(await cu.locator("#receipt").count(),0);
    await audit("no-result",false,cu);
    const [closed]=await Promise.all([cu.waitForEvent("download"),cu.locator("#status-json").click()]);
    const closedDoc=JSON.parse(fs.readFileSync(await closed.path()));
    assert.equal(closedDoc.provenance.native_predicate_value,null);
    assert.equal(closedDoc.verdict.result_issued,false);
    let st = state();
    assert.equal(st.attempts, 0);
    assert.equal(st.reserved, 1);
    assert.equal(st.activity[st.request].stage, "cancelled");
    await go("activity");
    await audit("decline-cancel");
    const [cancelled]=await Promise.all([op.waitForEvent("download"),go("report-json-"+st.request)]);
    const cancelledDoc=JSON.parse(fs.readFileSync(await cancelled.path()));
    assert.equal(cancelledDoc.provenance.lifecycle_stage,"cancelled");
    assert.equal(cancelledDoc.verdict.result_issued,false);
    await op.context().setOffline(true);
    await op.locator("#error").waitFor();
    assert(await op.locator("#screen").isHidden());
    await op.context().setOffline(false);
    await op.locator("#refresh").click();
    await op.locator("#screen").waitFor();
    assert.equal(state().attempts, 0);
    record(
      "decline before acceptance, cancel after release, disconnect and read-only recovery",
    );
    await stop();
    return;
  }
  const all = address
    ? ["web"]
    : ["web", "history", "custody", "reuse", "collective"];
  assert.equal(state().stage, "off");
  assert(!fs.existsSync(path.join(root, "native")));
  await op.getByText("Responded", { exact: true }).waitFor();
  await audit("first-launch", true);
  await action("settings").focus();
  await op.keyboard.press("Enter");
  assert.equal(await op.evaluate(() => document.activeElement.id), "title");
  await op.locator("#enable").click();
  await op.locator("#formError").waitFor();
  assert.equal(state().stage, "off");
  await go("initialize");
  await op.keyboard.press("Escape");
  assert(!cli("operator-status").identity_initialized);
  await go("initialize");
  await op.locator("#name").fill("cedar-01");
  await audit("onboarding");
  await commit();
  assert.deepEqual(state().native.status, cli("operator-status"));
  assert.deepEqual(state().native.inbox, cli("service", "exchange", "inbox"));
  await op
    .locator("#profile")
    .getByText("cedar-01")
    .waitFor({ state: "attached" });
  record("keyboard setup, Escape, native status and inbox parity");
  if (address) {
    await go("register");
    await op.locator("#address").fill(address);
    await commit();
    assert(cli("operator-status").registration_authenticated);
    assert(!cli("operator-status").control_proven);
    await op.locator("#tipOption summary").click();
    await op.locator("#destination").fill(address);
  }
  for (const d of all) await op.locator("#" + d).check();
  await op.locator("#jobs").fill(String(all.length));
  await audit("services", true);
  await op.locator("#enable").click();
  await audit("confirm-offer");
  assert.equal(state().stage, "off");
  await commit();
  await cu.locator("#request").waitFor();
  if (!address) {
    const st = state();
    assert.equal(st.stage, "available");
    await go("pause");
    const paused = cli(
      "control",
      "pause",
      "--case",
      root,
      "--consent",
      "--revision",
      String(st.revision),
    );
    assert.equal(paused.stage, "paused");
    await op.locator("#commit").click();
    await op
      .locator("#actionError")
      .getByText("State changed. Review again.")
      .waitFor();
    assert.deepEqual(report.errors, ["/decision 400"]);
    report.expectedStaleResponse = report.errors;
    report.errors = [];
    await op.locator("#back").click();
    await action("resume").waitFor();
    await audit("paused");
    await cu.getByText(/Waiting for your paired operator/).waitFor();
    await go("resume");
    await commit();
    await cu.locator("#request").waitFor();
    assert.equal(state().stage, "available");
    record("simultaneous CLI pause, stale GUI refused and GUI resume");
  }
  for (let [i, d] of all.entries()) {
    if (i) {
      await cu.locator("#again").click();
      await cu.locator("#driver").selectOption(d);
    }
    await approve("request");
    await go("inbox");
    await action("accept").waitFor();
    const req = state();
    assert.equal(req.stage, "review");
    assert.equal(req.job.manifest.driver, d);
    assert((await op.locator("main").innerText()).includes(req.request));
    await audit("inbox-" + d, !i);
    await go("accept");
    assert.equal(state().reserved, i);
    await commit();
    await cu.locator("#release").waitFor();
    await approve("release");
    await action("run").waitFor();
    if (i === 0 && !address) {
      const before = state(),
        old = links.operator;
      await stop("SIGTERM");
      await start();
      assert.notEqual(old, links.operator);
      const after = state();
      assert.equal(after.stage, "ready");
      assert.equal(after.attempts, 0);
      for (const k of [
        "native",
        "offer",
        "job",
        "pins",
        "request",
        "reserved",
        "volume",
      ])
        assert.deepEqual(after[k], before[k]);
      await go("inbox");
      await action("run").waitFor();
      await audit("recovered-ready", true);
      record(
        "SIGTERM after release, closed ports, private links rotated, authorization preserved",
      );
    }
    await go("run");
    if (!i) await audit("confirm-run");
    const t = clock();
    await commit();
    await cu.locator("#receipt").waitFor();
    durations("run_to_customer_result", t);
    const pin = req.request;
    await action("save-" + pin).waitFor();
    const snap = state();
    assert.equal(snap.stage, "delivered");
    assert.equal(snap.attempts, i + 1);
    assert.equal(
      snap.receipts[pin].report,
      JSON.parse(fs.readFileSync(path.join(base, "catalog.json")))[d]
        .native_report_commitment,
    );
    const [download] = await Promise.all([
      op.waitForEvent("download"),
      go("save-" + pin),
    ]);
    await download.saveAs(path.join(dest, d + ".json"));
    const signed = fs.readFileSync(path.join(dest,d+".json"));
    const card = op.locator('[data-report-pin="'+pin+'"]');
    for (let [page,host,label] of [[cu,cu.locator(".ev-report"),"customer"],[op,card,"operator"]]) {
      await host.locator(".ev-title").waitFor();
      const article = host.locator(".ev-title").locator("xpath=ancestor::article[1]");
      const text = await article.innerText();
      assert(text.indexOf("What was checked") < text.indexOf("Why it matters"));
      assert(!/[0-9a-f]{64}/.test(text));
      if (!i) await article.screenshot({path:path.join(dest,label+"-summary.png")});
      assert((await host.innerText()).includes("authenticated the signed delivery"));
      for (const fold of await host.locator("summary").all()) {
        await fold.focus();
        await page.keyboard.press("Enter");
      }
      await audit(label+"-"+d,false,page);
      if (!i) await page.screenshot({path:path.join(dest,label+"-expanded.png"),fullPage:true});
      assert.equal(await host.locator("details[open]").count(),4);
      let json;
      for (let [fmt,ext] of [["json","json"],["html","html"],["markdown","md"],["text","txt"]]){
        const ctl=page===cu?cu.locator("#report-"+fmt):action("report-"+fmt+"-"+pin);
        const [item]=await Promise.all([page.waitForEvent("download"),ctl.click()]);
        const bytes=fs.readFileSync(await item.path());
        assert(item.suggestedFilename().endsWith("."+ext));
        if(fmt==="json"){
          json=JSON.parse(bytes);
          assert.equal(json.verdict.status,"pass");
          assert.equal(json.provenance.native_report_commitment,snap.receipts[pin].report);
          assert.equal(json.provenance.request_pin,pin);
        }
        assert(bytes.includes(json.report_sha256));
        const out=path.join(dest,d+".report."+ext);
        if(page===cu) fs.writeFileSync(out,bytes);
        else assert.deepEqual(bytes,fs.readFileSync(out));
      }
    }
    const [afterExport]=await Promise.all([cu.waitForEvent("download"),cu.locator("#receipt").click()]);
    assert.deepEqual(JSON.parse(signed),JSON.parse(fs.readFileSync(await afterExport.path())));
    const [sameRole]=await Promise.all([op.waitForEvent("download"),go("save-"+pin)]);
    assert.deepEqual(signed,fs.readFileSync(await sameRole.path()));
    const replayArgs=[path.join(base,"free_protocol.py"),path.join(dest,d+".json"),path.join(base,"fixtures",d),"--request",pin];
    for(const [k,v] of Object.entries(snap.pins))replayArgs.push("--"+k,v);
    for(const [fmt,ext] of [["html","html"],["text","txt"],["markdown","md"],["json","json"]]){
      const offline=cp.execFileSync("python3",["-B",...replayArgs,"--report-format",fmt]);
      assert.deepEqual(offline,fs.readFileSync(path.join(dest,d+".report."+ext)));
    }
    await go("replay-" + pin);
    const restart = clock();
    await commit();
    durations("operator_replay", restart);
    await audit("evidence-" + d);
    report.drivers.push({
      driver: d,
      request: pin,
      report: snap.receipts[pin].report,
      bytes: req.job.bytes,
    });
    if (i === 2) {
      await op.locator("#notice").waitFor({ state: "hidden" });
      await audit("activity", true);
      await go("overview");
      await audit("overview", true);
    }
    record(d + " signed delivery, replay and download");
  }
  const final = state();
  report.pins = final.pins;
  report.bytes = final.volume;
  report.attempts = final.attempts;
  if (address) {
    await cu.locator("#optional").click();
    assert.equal(await cu.locator("#amount").inputValue(), "");
    await cu.locator("#amount").fill("2500");
    await cu.locator("#tip").click();
    await cu.getByText(/Nothing has been sent/).waitFor();
    assert.equal(state().observation, null);
    assert(!JSON.stringify(state()).includes("amount_sat"));
    record("private tip preview absent from operator state");
  } else {
    assert.equal(report.bytes, 160886);
    assert.equal(report.attempts, 5);
    assert.equal(await cu.locator("#optional").count(), 0);
    await go("overview");
    await op.getByText("Free limit reached").waitFor();
    if (!mobile)
      for (const width of [1024, 820, 740, 390, 320]) {
        await op.setViewportSize({ width, height: 840 });
        for (let page of ["overview", "inbox", "activity", "settings"]) {
          await go(page);
          await audit(page + "-" + width);
        }
      }
    assert(!cli("operator-status").registration_authenticated);
    record("allowance exhausted, no wallet registration");
  }
  await stop();
  record("safe UI stop, private descriptor removed and both origins closed");
}
(async () => {
  try {
    await run();
    assert.deepEqual(report.errors, []);
    assert.deepEqual(report.external, []);
    report.passed = true;
  } catch (err) {
    if (op && !op.isClosed()) {
      console.error((await op.locator("body").innerText()).slice(-1000));
      await op.screenshot({
        path: path.join(dest, "failed.png"),
        fullPage: true,
      });
    }
    throw err;
  } finally {
    if (proc && proc.exitCode === null) proc.kill("SIGTERM");
    if (browser) await browser.close();
    fs.writeFileSync(
      path.join(dest, "report.json"),
      JSON.stringify(report, null, 2) + "\n",
    );
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
