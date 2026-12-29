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
  const {
    start,
    step,
    state,
    check,
    checks,
    builder,
    download: save,
    marks,
    errors,
    viewport,
  } = require("./navigation.cjs");
  const results = [];
  try {
    const b = await start(browser, args.buyer),
      o = await start(browser, args.operator);
    const file = (n) => path.join(root, n);
    async function submit(p, id, vals = {}) {
      if (vals.file) vals.file = file(vals.file);
      const res = await step(p, id, vals);
      await check(p, res.role + "-" + res.stage);
      if (
        [
          "accepted",
          "wallet",
          "signed",
          "pending",
          "confirmed",
          "invoiced",
        ].includes(res.stage)
      )
        assert.equal(await p.locator("#fresh").count(), 0);
      if (res.stage === "invoiced") {
        assert.match(await p.locator("#stepLabel").innerText(), /Step 6/);
        assert.match(
          await p.locator("#payment-status").innerText(),
          /invoice only/,
        );
      }
      if (res.stage === "wallet") {
        assert.equal(
          await p.locator("#exports h2").innerText(),
          "09-wallet.zip",
        );
        assert.match(
          await p.locator("#payment-status").innerText(),
          /unsigned/,
        );
        assert(await p.locator("#exports .unsigned").isVisible());
      }
      if (res.stage === "confirmed")
        assert.match(
          await p.locator("#payment-status").innerText(),
          /Confirmed at the verified tip/,
        );
      results.push([res.role, id, res.stage]);
      return res;
    }
    const download = (p, n) => save(p, n, file(n));
    async function snap(p, name) {
      await p.evaluate(() => window.scrollTo(0, 0));
      await p.screenshot({
        path: path.join(dir, name + ".png"),
        fullPage: true,
      });
    }
    async function localHelp(p) {
      const before = await state(p);
      await p.locator("#show-record").press("Enter");
      assert(
        await p
          .locator("#record-title")
          .evaluate((x) => x === document.activeElement),
      );
      await p.locator(".order .return-case").press("Enter");
      await p.locator("#show-log").press("Enter");
      assert(await p.locator("#events").isVisible());
      await p.locator("#record .return-case").press("Enter");
      await p.locator("#help summary").press("Enter");
      assert(await p.locator("#missing").isVisible());
      if(before.stage==="wallet")assert.match(await p.locator("#missing").innerText(),/signed\.hex/);
      await check(p, before.role + "-help-" + before.stage);
      await p.locator("#help .return-case").press("Enter");
      assert(
        await p.locator("#title").evaluate((x) => x === document.activeElement),
      );
      assert.deepEqual(await state(p), before);
    }
    await check(b, "pair");
    await localHelp(o);
    await localHelp(b);
    await snap(o, "operator-start");
    const paired = await submit(b, "pair", { peer: args.operatorkey });
    await submit(o, "pair", { peer: args.buyerkey });
    await snap(b, "request");
    await builder(b, paired, root, dir);
    await submit(b, "draft", { file: "unsigned-request.json" });
    await submit(b, "request");
    await download(b, "01-request.zip");
    await submit(o, "inquiry", { file: "01-request.zip" });
    await snap(o, "operator-quote");
    await submit(o, "quote", { amount: 10000 });
    await download(o, "02-quote.zip");
    await submit(b, "read_quote", { file: "02-quote.zip" });
    assert.match(await b.locator("#cost").innerText(), /10,000 test sats/);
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
    await snap(b, "authorize");
    await submit(b, "authorize");
    await download(b, "05-authorized.zip");
    await submit(o, "authorization", { file: "05-authorized.zip" });
    await submit(o, "deliver");
    await download(o, "06-delivery.zip");
    await submit(b, "verify", { file: "06-delivery.zip" });
    await snap(b, "result");
    await download(b, "verified-result.zip");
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
    assert.match(await b.locator("#cost").innerText(), /10,368 test sats/);
    assert.match(
      await b.locator("#cost").innerText(),
      /9,632 returns as change/,
    );
    await snap(b, "plan");
    await submit(b, "export");
    await snap(b, "wallet");
    await localHelp(b);

    assert(await b.locator("#signed button").isDisabled());
    await download(b, "09-wallet.zip");
    await b.reload();
    await b.locator("#signed").waitFor();
    assert.equal((await state(b)).stage, "wallet");
    assert.equal(await b.locator("#submit").count(), 0);
    await ask({ action: "sign", txid });
    await submit(b, "signed", { file: "signed.hex" });
    await submit(b, "submit", { txid });
    await submit(b, "observe");
    await snap(b, "pending");
    const { tip } = await ask({ action: "mine" });
    await submit(b, "observe");
    await submit(b, "confirm", { tip });
    await snap(b, "receipt-export");
    await download(b, "10-receipt.zip");
    await submit(o, "reconcile", { file: "10-receipt.zip", tip });
    await snap(o, "receipt");
    assert.equal((await state(b)).settled_sat, 10000);
    assert.equal(marks.size, 7);
    assert.deepEqual(errors, []);
    fs.writeFileSync(
      path.join(dir, "browser.json"),
      JSON.stringify(
        { viewport, results, axeChecked: checks, errors },
        null,
        2,
      ),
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
