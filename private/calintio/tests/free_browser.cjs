"use strict";
const { chromium } = require("playwright"),
  assert = require("node:assert/strict"),
  fs = require("node:fs"),
  path = require("node:path");
const axe = fs.readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");
async function run() {
  const config = JSON.parse(fs.readFileSync(0, "utf8"));
  const { dest, mobile, drivers, address } = config;
  const viewport = mobile
    ? { width: 375, height: 812 }
    : { width: 1360, height: 980 };
  const report = {
    viewport,
    drivers,
    actions: [],
    scans: [],
    errors: [],
    external: [],
    receipts: [],
    walletCalls: 0,
    uploads: 0,
  };
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  try {
    async function page(role) {
      const url = config[role],
        ctx = await browser.newContext({
          viewport,
          isMobile: mobile,
          hasTouch: mobile,
          serviceWorkers: "block",
        });
      const p = await ctx.newPage();
      p.setDefaultTimeout(10000);
      p.on("pageerror", (e) => report.errors.push(e.message));
      p.on("response", (r) => {
        if (r.status() >= 400)
          report.errors.push(new URL(r.url()).pathname + " " + r.status());
      });
      p.on("filechooser", () => {
        report.uploads++;
      });
      await ctx.route("**/*", (r) => {
        const target = new URL(r.request().url());
        if (target.protocol === "blob:") return r.continue();
        if (
          target.origin !== new URL(url).origin ||
          !/^\/(state|(free|report)\.(js|css)|decision|favicon.ico|receipt\/[a-f0-9]{64})?$/.test(
            target.pathname,
          )
        ) {
          report.external.push(target.pathname);
          return r.abort();
        }
        if (/wallet|invoice|signer|settlement/.test(target.pathname))
          report.walletCalls++;
        return r.continue();
      });
      if (role === "customer") {
        await ctx.exposeFunction("traceControl", (e) => report.actions.push(e));
        await ctx.addInitScript(() => {
          for (const type of ["input", "click"])
            document.addEventListener(
              type,
              (e) => {
                let x = e.target.closest("button,input,select,summary");
                if (!x || (!e.isTrusted && x.tagName !== "SELECT")) return;
                if (
                  (type === "input" && x.type === "checkbox") ||
                  (type === "click" &&
                    (x.type === "number" || x.tagName === "SELECT"))
                )
                  return;
                window.traceControl([type, x.id || x.tagName]);
              },
              true,
            );
        });
      }
      await p.goto(url);
      await p.locator("#title").waitFor();
      return p;
    }
    async function audit(p, step, photo = false) {
      const overflow = await p.evaluate(
        () => document.documentElement.scrollWidth - innerWidth,
      );
      assert(overflow <= 0, step + " overflow " + overflow);
      if (!(await p.evaluate(() => !!window.axe))) await p.evaluate(axe);
      const violations = await p.evaluate(async () =>
        (
          await window.axe.run({
            runOnly: {
              type: "tag",
              values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"],
            },
          })
        ).violations.map((v) => [
          v.id,
          v.nodes.map((n) => [n.target, n.failureSummary]),
        ]),
      );
      assert.deepEqual(violations, [], step + " " + JSON.stringify(violations));
      report.scans.push(step);
      if (photo)
        await p.screenshot({
          path: path.join(dest, step + ".png"),
          fullPage: true,
        });
    }
    async function approve(p, id) {
      const btn = p.locator("#" + id);
      await btn.waitFor();
      assert(await btn.isDisabled(), id + " allowed without consent");
      await p.locator("#consent").check();
      await btn.click();
    }
    const op = await page("operator"),
      cu = await page("customer");
    await audit(op, "offer");
    await audit(cu, "waiting");
    for (const driver of drivers) await op.locator("#" + driver).check();
    await op.locator("#jobs").fill(String(drivers.length));
    if (address) await op.locator("#address").fill(address);
    await approve(op, "enable");
    for (const [i, driver] of drivers.entries()) {
      if (i) await cu.locator("#again").click();
      await cu.locator("#request").waitFor();
      const start = report.actions.length;
      if (i) await cu.locator("#driver").selectOption(driver);
      if (!i) await audit(cu, "request", true);
      assert(
        !/wallet|invoice|bitcoin address|tip|pay now/i.test(
          await cu.locator("body").innerText(),
        ),
      );
      await approve(cu, "request");
      await op.locator("#accept").waitFor();
      await audit(op, "accept-" + driver);
      assert(!(await cu.locator("#release").count()));
      await approve(op, "accept");
      await cu.locator("#release").waitFor();
      if (!i) await audit(cu, "consent", true);
      await approve(cu, "release");
      await op.locator("#run").waitFor();
      if (!i) {
        await op.reload();
        await op.locator("#run").waitFor();
        await audit(op, "ready");
      }
      await approve(op, "run");
      await cu.locator("#receipt").waitFor();
      assert.equal(await cu.locator("#title").innerText(), "Verified result");
      assert(
        !/invoice|wallet|unpaid|settlement|balance due/i.test(
          await cu.locator("body").innerText(),
        ),
      );
      await audit(cu, "verified-" + driver, !i);
      const actions = report.actions.slice(start).map((r) => r[1]);
      assert.deepEqual(actions, [
        ...(i ? ["driver"] : []),
        "consent",
        "request",
        "consent",
        "release",
      ]);
      const [download] = await Promise.all([
        cu.waitForEvent("download"),
        cu.locator("#receipt").click(),
      ]);
      await download.saveAs(path.join(dest, driver + ".json"));
      report.receipts.push({ driver, actions, eventsToResult: actions.length });
      if (!address) {
        assert.equal(
          await cu.locator("#optional,#tip,#amount,#skip").count(),
          0,
        );
        continue;
      }
      await cu.locator("#optional").click();
      await cu.locator("#amount").waitFor();
      assert((await cu.locator("body").innerText()).includes(address));
      assert.equal(await cu.locator("#amount").inputValue(), "");
      await audit(cu, "optional-" + driver, !i);
      if (!i) {
        await cu.locator("#skip").click();
        await cu.getByText(/Tip skipped/).waitFor();
        await cu.reload();
        await cu.locator("#receipt").waitFor();
        assert.equal(await cu.locator("#optional").count(), 0);
        await audit(cu, "declined", true);
      } else {
        await cu.locator("#amount").fill("0");
        await cu.locator("#tip").click();
        assert(await cu.locator("#amount:invalid").count());
        await cu.locator("#amount").fill("2500");
        await cu.locator("#tip").click();
        await cu.getByText(/Nothing has been sent/).waitFor();
        const text = await cu.locator("body").innerText();
        assert(text.includes(address) && text.includes("2,500 test sats"));
        await audit(cu, "review", true);
        await cu.locator("#back").click();
        await cu.locator("#receipt").waitFor();
        await cu.reload();
        await cu.locator("#receipt").waitFor();
        await cu.locator("#details").click();
        await cu.locator("#back").waitFor();
        assert.equal(await cu.locator("#tip").count(), 0);
      }
    }
    assert.deepEqual(report.errors, []);
    assert.deepEqual(report.external, []);
    assert.equal(report.walletCalls + report.uploads, 0);
    fs.writeFileSync(
      path.join(dest, "browser.json"),
      JSON.stringify(report, null, 2),
    );
    console.log(
      "PASS",
      viewport.width,
      drivers.join(","),
      report.scans.length,
      "scans",
      address ? "skip and prepare" : "no tip address",
    );
  } finally {
    await browser.close();
  }
}
run().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
