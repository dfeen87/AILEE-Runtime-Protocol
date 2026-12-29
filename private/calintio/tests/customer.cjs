const { chromium } = require("playwright"),
  fs = require("node:fs"),
  assert = require("node:assert/strict"),
  path = require("node:path");
const stdin = require("node:readline")
  .createInterface({ input: process.stdin })
  [Symbol.asyncIterator]();
async function next() {
  return JSON.parse((await stdin.next()).value);
}
async function ask(data) {
  console.log(JSON.stringify(data));
  return await next();
}
(async () => {
  const args = await next(),
    root = args.folder,
    dir = args.dest;
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  const results = [],
    errors = [],
    pages = [];
  try {
    async function start(url) {
      let page = await browser.newPage({
        viewport: { width: 1360, height: 1000 },
        acceptDownloads: true,
      });
      page.setDefaultTimeout(12000);
      page.on("pageerror", (e) => errors.push(e.message));
      await page.route("**/*", (route) =>
        new URL(route.request().url()).origin === new URL(url).origin
          ? route.continue()
          : route.abort(),
      );
      await page.goto(url);
      await page.locator("#pair").waitFor();
      let r = await page.request.get(new URL(url).origin + "/state");
      assert.equal(r.status(), 403);
      pages.push(page);
      return page;
    }
    const b = await start(args.buyer),
      o = await start(args.operator);
    const file = (n) => path.join(root, n);
    const state = async (p) => await p.evaluate(() => api("state"));
    async function submit(p, id, vals = {}) {
      const f = p.locator("form#" + id);
      await f.waitFor();
      assert(await f.locator("button").isDisabled());
      for (const [k, v] of Object.entries(vals)) {
        const inp = f.locator("[name=" + k + "]");
        if (k === "file") await inp.setInputFiles(file(v));
        else await inp.fill(String(v));
      }
      await f.locator("[type=checkbox]").check();
      const [resp] = await Promise.all([
        p.waitForResponse((r) => r.url().endsWith("/decision")),
        f.locator("button").click(),
      ]);
      const res = await resp.json();
      assert(resp.ok(), JSON.stringify(res));
      await p.waitForFunction(
        (stage) =>
          document.getElementById("title").textContent === pages[stage][1],
        res.stage,
      );
      results.push([res.role, id, res.stage]);
      assert(
        await p.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
      );
      return res;
    }
    async function download(p, name) {
      const [dl] = await Promise.all([
        p.waitForEvent("download"),
        p.getByText("Save " + name, { exact: true }).click(),
      ]);
      assert.equal(dl.suggestedFilename(), name);
      await dl.saveAs(file(name));
    }
    async function snap(p, name) {
      await p.evaluate(() => window.scrollTo(0, 0));
      await p.screenshot({
        path: path.join(dir, name + ".png"),
        fullPage: true,
      });
    }
    await submit(b, "pair", { peer: args.operatorkey });
    await submit(o, "pair", { peer: args.buyerkey });
    await submit(b, "draft", { file: "draft.json" });
    await submit(b, "request");
    await download(b, "01-request.zip");
    await submit(o, "inquiry", { file: "01-request.zip" });
    await submit(o, "quote", { amount: 10000 });
    await download(o, "02-quote.zip");
    await submit(b, "read_quote", { file: "02-quote.zip" });
    await snap(b, "quote");
    const { pin } = await submit(b, "propose");
    await download(b, "03-proposal.zip");
    await submit(o, "proposal", { file: "03-proposal.zip", pin });
    await submit(o, "agree");
    await download(o, "04-agreement.zip");
    await submit(b, "agreement", { file: "04-agreement.zip" });
    await b.reload();
    await b.locator("#approve").waitFor();
    await submit(b, "approve");
    await b.setViewportSize({ width: 375, height: 800 });
    await snap(b, "authorize-mobile");
    await submit(b, "authorize");
    await download(b, "05-authorized.zip");
    await submit(o, "authorization", { file: "05-authorized.zip" });
    await submit(o, "deliver");
    await download(o, "06-delivery.zip");
    await b.setViewportSize({ width: 1360, height: 1000 });
    await submit(b, "verify", { file: "06-delivery.zip" });
    await snap(b, "result");
    await submit(b, "review");
    await download(b, "07-review.zip");
    await submit(o, "receive_review", { file: "07-review.zip" });
    await submit(o, "invoice", { rate: 2 });
    await download(o, "08-invoice.zip");
    await submit(b, "inspect", { file: "08-invoice.zip", payee: args.payee });
    await submit(b, "estimate", {
      outpoint: args.outpoint,
      change: args.change,
      max_fee: 500,
      max_rate: 5,
    });
    const { txid } = await submit(b, "accept");
    await snap(b, "plan");
    await submit(b, "export");
    await download(b, "09-wallet.zip");
    await ask({ action: "sign", txid });
    await submit(b, "signed", { file: "signed.hex" });
    await submit(b, "submit", { txid });
    await submit(b, "observe");
    await snap(b, "pending");
    const { tip } = await ask({ action: "mine" });
    await submit(b, "observe");
    await submit(b, "confirm", { tip });
    await download(b, "10-receipt.zip");
    await submit(o, "reconcile", { file: "10-receipt.zip", tip });
    await snap(o, "receipt");
    assert.equal((await state(b)).settled_sat, 10000);
    assert.deepEqual(errors, []);
    fs.writeFileSync(
      path.join(dir, "browser.json"),
      JSON.stringify({ results, errors }, null, 2),
    );
  } finally {
    await browser.close();
  }
})()
  .then(() => process.exit(0))
  .catch((e) => {
    console.error(e);
    process.exit(1);
  });
