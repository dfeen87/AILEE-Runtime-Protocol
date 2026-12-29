const fs = require("node:fs"),
  path = require("node:path"),
  assert = require("node:assert/strict");
const { chromium } = require("playwright");
const {
  start,
  step,
  state,
  check,
  checks,
  builder,
  download,
  events,
  errors,
  viewport,
} = require("./navigation.cjs");

async function fresh(p, reason, reuse = false) {
  const f = p.locator("#fresh");
  if (!(await f.isVisible())) await p.locator("#jump").press("Enter");
  const button = f.locator("button");
  assert(await button.isDisabled());
  await f.locator("select").selectOption(reason);
  if (reuse) {
    await f.locator("[name=consent]").check();
    await f.locator("[name=reuse]").check();
    assert(await button.isDisabled());
  }
  await f.locator("[name=consent]").press("Space");
  const [r] = await Promise.all([
    p.waitForResponse((r) => r.url().endsWith("/decision")),
    button.press("Enter"),
  ]);
  const res = await r.json();
  assert(r.ok(), JSON.stringify(res));
  await p.locator("#pair").waitFor();
  assert.equal(res.stage, "pair");
  assert.equal(res.revision, 0);
  assert.equal(res.generation, 2);
  assert(
    !res.peer &&
      !res.invoice_id &&
      !res.pin &&
      !res.request_id &&
      !res.agreement_sha256,
  );
  assert.deepEqual(res.exports, []);
  assert.equal(await p.locator("#pair-peer").inputValue(), "");
  assert(await p.locator("#pair button").isDisabled());
  assert(await p.locator("#returning").isVisible());
  return res;
}
async function main() {
  const { cases, dest } = JSON.parse(fs.readFileSync(0, "utf8"));
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  const requests = [];
  try {
    for (const [driver, c] of Object.entries(cases)) {
      const b = await start(browser, c.buyer),
        o = await start(browser, c.operator);
      const file = (n) => path.join(c.folder, n);
      const init = await step(b, "pair", { peer: c.operatorkey });
      await step(o, "pair", { peer: c.buyerkey });
      const draft = await builder(b, init, c.folder);
      if (driver === "web") {
        const error = await step(
          b,
          "draft",
          { file: path.join(cases.history.folder, "unsigned-request.json") },
          true,
        );
        assert.match(error.error, /does not match/);
        assert.equal((await state(b)).stage, "draft");
      }
      const checked = await step(b, "draft", { file: draft });
      assert.equal(checked.driver, driver);
      await step(b, "request");
      await download(b, "01-request.zip", file("01-request.zip"));
      const received = await step(o, "inquiry", {
        file: file("01-request.zip"),
      });
      assert.equal(received.driver, driver);
      assert.equal(received.stage, "quote");
      assert.equal(received.evidence_sha256, checked.evidence_sha256);
      const quoted = await step(o, "quote", { amount: 10000 });
      await download(o, "02-quote.zip", file("02-quote.zip"));
      requests.push(driver);
      if (driver !== "web") {
        const quote = await step(b, "read_quote", {
          file: file("02-quote.zip"),
        });
        assert.equal(quote.stage, "review_quote");
        await check(b, driver + "-private-quote");
        if (driver === "custody") {
          b.once("dialog", (d) => d.dismiss());
          await b.locator("#stop button").press("Enter");
          assert.equal((await state(b)).stage, "review_quote");
          b.once("dialog", (d) => d.accept());
          await b.locator("#stop button").press("Enter");
          await b
            .getByRole("heading", { name: "Case stopped locally" })
            .waitFor();
          assert.equal((await state(b)).stage, "stopped");
        }
      } else {
        for (const role of ["buyer", "operator"]) {
          fs.copyFileSync(file(role + "/case.json"), file(role + "-before"));
          fs.copyFileSync(file(role + "/trust.json"), file(role + "-trust"));
        }
        const stale = await start(browser, c.buyer, "#read_quote");
        const old = await state(b);
        const mismatch = await step(
          b,
          "read_quote",
          { file: path.join(cases.reuse.folder, "02-quote.zip") },
          true,
        );
        assert.match(mismatch.error, /different counterpart key/);
        assert.deepEqual(await state(b), old);
        await b.locator("#check-peer").waitFor();
        await b.locator("#check-peer").fill(c.operatorkey);
        assert.match(
          await b.locator("#recovery [role=status]").innerText(),
          /Same public key/,
        );
        await b.locator("#check-peer").fill(cases.reuse.operatorkey);
        assert.match(
          await b.locator("#recovery [role=status]").innerText(),
          /Different public key/,
        );
        assert.equal((await state(b)).peer, c.operatorkey);
        await check(b, "changed-counterpart");
        await b.screenshot({
          path: path.join(dest, "recovery.png"),
          fullPage: true,
        });
        const newB = await fresh(b, "lost", true),
          newO = await fresh(o, "changed");
        assert.notEqual(newB.key, old.key);
        assert.notEqual(newO.key, quoted.key);
        assert.equal(newB.retained_sha, checked.draft_sha256);
        assert.equal(newB.archives[0].peer, old.peer);
        assert.equal(newB.archives[0].stage, "requested");
        const denied = await step(
          stale,
          "read_quote",
          { file: file("02-quote.zip") },
          true,
        );
        assert.match(denied.error, /Another case/);
        assert.equal((await state(b)).stage, "pair");
        await stale.close();
        await b.reload();
        await b.locator("#pair").waitFor();
        assert.equal((await state(b)).key, newB.key);
        await b.locator("#record summary").press("Enter");
        await check(b, "archive");
        await download(b, "case-1-audit.json", file("case-1-audit.json"));
        const audit = JSON.parse(
          fs.readFileSync(file("case-1-audit.json"), "utf8"),
        );
        assert.equal(audit.peer, old.peer);
        assert.equal(audit.request_id, checked.request_id);
        assert(!audit.address && !audit.manifest && !audit.files);
        await step(o, "pair", { peer: newB.key });
        await step(b, "pair", { peer: newO.key });
        await check(b, "retained-draft");
        assert(await b.locator("#reuse button").isDisabled());
        const same = await step(b, "reuse");
        assert.equal(same.request_id, checked.request_id);
        assert.equal(same.draft_sha256, checked.draft_sha256);
        assert.equal(same.stage, "request");
        assert.deepEqual(same.exports, []);
        assert(await b.locator("#request button").isDisabled());
      }
      console.log(
        "PASS",
        driver,
        "private draft, signed inquiry, operator verification and quote",
      );
      await b.close();
      await o.close();
    }
    assert.deepEqual(errors, []);
    assert.equal(requests.length, 5);
    fs.writeFileSync(
      path.join(dest, "requests.json"),
      JSON.stringify(
        { viewport, requests, axeChecked: checks, errors },
        null,
        2,
      ),
    );
    console.log(
      "PASS consent cleared on edits, clipboard write and selection fallback, return links, refusal, wrong manifest, changed key, explicit fresh pair, stale tab, audit, draft reuse before signing",
    );
  } finally {
    await browser.close();
  }
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
