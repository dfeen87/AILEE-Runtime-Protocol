"use strict";
const { chromium } = require("playwright");
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
const axe = fs.readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");

const stdin = require("node:readline")
  .createInterface({ input: process.stdin })
  [Symbol.asyncIterator]();

async function nextMsg() {
  const { value } = await stdin.next();
  return JSON.parse(value);
}
async function ask(obj) {
  console.log(JSON.stringify(obj));
  return await nextMsg();
}

(async () => {
  const cfg = await nextMsg();
  const mobile = Boolean(cfg.mobile);
  const viewport = mobile ? { width: 375, height: 812 } : { width: 1360, height: 980 };
  const dest = cfg.dest;
  const errors = [];
  const expectedRefusalErrors = [];
  let expectOne400 = false;
  const axeScans = [];
  let manualFileUploads = 0;

  // Measure ONLY mandatory deliberate customer actions in the normal journey,
  // separately from optional memo / wallet-prefs / negative-test exercises.
  const interactions = {
    stage1_request_mandatory: 0,
    stage2_approve_mandatory: 0,
    stage3_result_mandatory: 0,
    external_signer_mandatory: 0,
    optional_note_entry: 0,
    optional_wallet_prefs_test: 0,
    negative_fee_cap_test: 0,
    manual_hashes_typed: 0,
    manual_zip_uploads: 0,
    terminal_commands_after_setup: 0,
  };

  const browser = await chromium.launch({ channel: "chrome", headless: true });
  try {
    async function openPage(url, label) {
      const ctx = await browser.newContext({ viewport, isMobile: mobile, hasTouch: mobile });
      const p = await ctx.newPage();
      p.setDefaultTimeout(22000);
      p.on("pageerror", (e) => errors.push(`${label}: ${e.message}`));
      p.on("console", (m) => {
        if (m.type() === "error") {
          const txt = m.text();
          if (expectOne400 && /status of 400/.test(txt)) {
            expectOne400 = false;
            expectedRefusalErrors.push(`${label}: ${txt}`);
          } else {
            errors.push(`${label} console: ${txt}`);
          }
        }
      });
      await p.route("**/*", (route) => {
        const u = new URL(route.request().url());
        if (u.origin !== new URL(url).origin) {
          errors.push(`${label} off-origin: ${u.origin}`);
          return route.abort();
        }
        return route.continue();
      });
      const origSetInput = p.setInputFiles.bind(p);
      p.setInputFiles = async (...a) => {
        manualFileUploads += 1;
        interactions.manual_zip_uploads += 1;
        return origSetInput(...a);
      };
      await p.goto(url);
      await p.locator("#content").waitFor({ state: "visible" });
      return p;
    }

    async function audit(p, label) {
      assert(
        await p.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
        `Horizontal overflow on ${label} (${viewport.width}px)`,
      );
      if (!(await p.evaluate(() => Boolean(window.axe)))) {
        await p.evaluate(axe);
      }
      const res = await p.evaluate(async () =>
        (
          await window.axe.run(document, {
            runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] },
          })
        ).violations.map((v) => [v.id, v.nodes.map((n) => n.target)]),
      );
      assert.deepEqual(res, [], `axe violation on ${label}: ${JSON.stringify(res)}`);
      axeScans.push(label);
    }

    async function snap(p, name) {
      await p.evaluate(() => window.scrollTo(0, 0));
      await p.screenshot({ path: path.join(dest, `${mobile ? "mobile" : "desktop"}-${name}.png`), fullPage: true });
    }

    async function checkAndSubmit(p, formSel) {
      const f = p.locator(formSel);
      await f.waitFor({ state: "visible" });
      const cb = f.locator('input[type="checkbox"]').last();
      await cb.check();
      const btn = f
        .locator('button[type="submit"], button:not([type])')
        .filter({ hasNotText: "Decline" })
        .filter({ hasNotText: "Finish" })
        .filter({ hasNotText: "Read active tip" })
        .last();
      await btn.click();
    }

    let op = await openPage(cfg.operator_url, "operator");
    const cu = await openPage(cfg.buyer_url, "customer");
    // Open External Signer tab (models separate wallet app; auto-stages single public funding summary).
    const sg = await openPage(cfg.signer_url, "signer");

    // 1. Operator opts in and lists availability for customer discovery.
    await audit(op, "op-opt-in");
    await op.locator("#op-display-name").fill("Pilot Operator");
    await checkAndSubmit(op, "#relay-open-form");
    await op.locator("#pair-invite-text").waitFor({ state: "visible" });

    // 2. Customer Stage 1: Request (NO hashes, NO invites pasted, NO ZIP files!)
    await cu.locator("#eligible-ops-list .op-card").waitFor({ state: "visible" });
    assert.match(await cu.locator("#stepLabel").innerText(), /Stage 1 of 3 · Request/);
    assert.equal(await cu.locator("#advanced-drawer").evaluate((d) => d.open), false);
    await audit(cu, "s1-request");
    await snap(cu, "s1-request");

    await cu.locator("#req-question").fill("Verify Calintio mirror matches origin PRIVATE-MEMO-CHECK-771");
    interactions.optional_note_entry += 1;
    await cu.locator("#req-consent").check();
    await cu.locator("#req-submit").click();
    interactions.stage1_request_mandatory += 2; // checkbox + Request quote
    await cu.locator(".sas-box code").waitFor({ state: "visible" });
    const cuSas = (await cu.locator(".sas-box code").innerText()).trim();

    // 3. Operator verifies matching SAS and confirms pairing.
    await op.locator(".sas-box code").waitFor({ state: "visible" });
    const opSas = (await op.locator(".sas-box code").innerText()).trim();
    assert.equal(opSas, cuSas, "SAS codes must match identically");
    await audit(op, "op-sas");
    await checkAndSubmit(op, "#relay-confirm-form");

    // Operator reviews 01-request.zip and quotes 10,000 test sats.
    await op.locator("#relay-apply-inquiry").waitFor({ state: "visible" });
    await checkAndSubmit(op, "#relay-apply-inquiry");
    await op.locator("#coord-quote").waitFor({ state: "visible" });
    assert.match(await op.locator(".cost-floor").innerText(), /100 test sats/);
    await op.locator("#coord-quote-amount").fill("10000");
    await checkAndSubmit(op, "#coord-quote");

    // 4. Customer Stage 2A: Approve quote (plain language, operator, scope, price, est. fee).
    await cu.locator("#screen2-quote-form").waitFor({ state: "visible" });
    assert.match(await cu.locator("#stepLabel").innerText(), /Stage 2 of 3 · Approve/);
    await audit(cu, "s2-quote");
    await snap(cu, "s2-quote");
    await checkAndSubmit(cu, "#screen2-quote-form");
    interactions.stage2_approve_mandatory += 2; // checkbox + Approve quote

    // 5. Operator checks 03-proposal.zip and countersigns agreement.
    await op.locator("#relay-apply-proposal").waitFor({ state: "visible" });
    await checkAndSubmit(op, "#relay-apply-proposal");
    await op.locator("#coord-agree").waitFor({ state: "visible" });
    await checkAndSubmit(op, "#coord-agree");

    // 6. Customer Stage 2B: Separate meaningful consent for evidence disclosure!
    await cu.locator("#screen2-evidence-form").waitFor({ state: "visible" });
    await audit(cu, "s2-evidence");
    await snap(cu, "s2-evidence");
    await checkAndSubmit(cu, "#screen2-evidence-form");
    interactions.stage2_approve_mandatory += 2; // checkbox + Authorize & send evidence

    // 7. Mid-session OPERATOR RESTART right after 05-authorized.zip arrives!
    await op.locator("#relay-apply-authorization").waitFor({ state: "visible" });
    await op.close();
    const restarted = await ask({ action: "restart_operator" });
    op = await openPage(restarted.operator_url, "operator-restarted");
    await op.locator("#relay-apply-authorization").waitFor({ state: "visible" });
    await checkAndSubmit(op, "#relay-apply-authorization");
    await op.locator("#coord-deliver").waitFor({ state: "visible" });
    await checkAndSubmit(op, "#coord-deliver");

    // 8. Customer Stage 3: Result appears FIRST (auto-replayed read-only locally)!
    await cu.locator("#result-hero").waitFor({ state: "visible" });
    assert.match(await cu.locator("#stepLabel").innerText(), /Stage 3 of 3 · Result/);
    assert.match(await cu.locator("#result-hero").innerText(), /Independently verified on your device/);
    await audit(cu, "s3-verified");
    await snap(cu, "s3-verified");

    // Exercise optional local wallet preferences (opt-in save + remove; never authorizes payment).
    await cu.locator("#screen3-wallet-prefs summary").click();
    await cu.locator("#s3-pref-max-fee").fill("500");
    await cu.locator("#s3-pref-max-rate").fill("5");
    await cu.locator("#s3-pref-opt-in").check();
    await cu.locator("#s3-wallet-prefs-form").getByRole("button", { name: "Save preferences" }).click();
    await cu.locator("#screen3-wallet-prefs:not([open])").waitFor();
    await cu.locator("#screen3-wallet-prefs summary").click();
    await cu.locator("#screen3-wallet-prefs").getByRole("button", { name: "Remove saved preferences" }).click();
    await cu.locator("#screen3-wallet-prefs:not([open])").waitFor();
    await cu.locator("#screen3-wallet-prefs summary").click();
    interactions.optional_wallet_prefs_test += 8;

    // Customer explicitly requests invoice (shares public funding address + single-order review).
    await checkAndSubmit(cu, "#screen3-review-form");
    interactions.stage3_result_mandatory += 2; // checkbox + Share review & request invoice

    // 9. Operator verifies review & issues invoice at 2 sat/vB.
    await op.locator("#relay-apply-receive_review").waitFor({ state: "visible" });
    await checkAndSubmit(op, "#relay-apply-receive_review");
    await op.locator("#coord-invoice").waitFor({ state: "visible" });
    await op.locator("#coord-invoice-rate").fill("2");
    await checkAndSubmit(op, "#coord-invoice");

    // 10. Customer auto-validates invoice AND auto-calculates exact fees read-only -> straight to Reserve & prepare wallet!
    await cu.locator("#screen3-accept-form").waitFor({ state: "visible" });
    await audit(cu, "s3-estimate");
    await snap(cu, "s3-estimate");

    // Negative check: tighten fee cap below 368 sats via expandable override and confirm refusal!
    await cu.locator("#revise-estimate summary").click();
    expectOne400 = true;
    await cu.locator("#s3-rev-max_fee").fill("100");
    await checkAndSubmit(cu, "#screen3-revise-form");
    await cu.locator("#error").waitFor({ state: "visible" });
    assert.match(await cu.locator("#error").innerText(), /Fee exceeds your limits/i);
    assert.equal(expectedRefusalErrors.length, 1, "Expected exact HTTP 400 refusal log for excessive fee check");
    interactions.negative_fee_cap_test += 4;

    // Now accept the auto-calculated valid payment plan!
    await checkAndSubmit(cu, "#screen3-accept-form");
    interactions.stage3_result_mandatory += 2; // checkbox + Reserve & prepare wallet

    // 11. External Signer auto-loads & read-only inspects 09-wallet.zip (zero Refresh/Inspect/txid-paste!).
    await cu.locator("a.wallet-link-btn").waitFor({ state: "visible" });
    await sg.reload();
    await sg.locator("#sign-form").waitFor({ state: "visible" });
    await audit(sg, "signer-inspect");
    await snap(sg, "signer-inspect");
    await sg.locator("#sign-consent").check();
    await sg.locator("#sign-btn").click();
    interactions.external_signer_mandatory += 2; // checkbox + Approve & sign
    await sg.locator("#signed-status .good").waitFor({ state: "visible" });

    // 12. Calintio auto-verifies signed.hex read-only -> straight to explicit single broadcast!
    await cu.locator("#screen3-submit-form").waitFor({ state: "visible" });
    await audit(cu, "s3-broadcast");
    await snap(cu, "s3-broadcast");
    await checkAndSubmit(cu, "#screen3-submit-form");
    interactions.stage3_result_mandatory += 2; // checkbox + Send payment once

    // Pending state clearly shown!
    await cu.locator(".pending-box").waitFor({ state: "visible" });
    assert.match(await cu.locator(".pending-box").innerText(), /Pending · 0 of 2 confirmations/);
    await audit(cu, "s3-pending");
    await snap(cu, "s3-pending");

    // Mine 2 disposable regtest blocks from External Signer lab drawer (zero terminal!).
    await sg.locator("#lab-box summary").click();
    await sg.locator("#mine-btn").click();
    await sg.waitForFunction(() => /Mined to height/.test(document.getElementById("mine-status").textContent));

    // Customer auto-observes 2 confirmations & auto-reads own observer tip -> 1 click Verify & share receipt!
    await cu.locator("#screen3-confirm-btn").waitFor({ state: "visible" });
    await cu.locator("#screen3-confirm-btn").click();
    interactions.stage3_result_mandatory += 1; // Verify & share receipt

    await cu.locator(".confirmed-box").waitFor({ state: "visible" });
    assert.match(await cu.locator(".confirmed-box").innerText(), /10,000 test sats confirmed at depth 2/);
    await audit(cu, "s3-confirmed");
    await snap(cu, "s3-confirmed");

    // Operator reconciles against OWN observer node.
    await op.locator("#relay-apply-reconcile").waitFor({ state: "visible" });
    await op.locator("#relay-apply-reconcile").getByRole("button", { name: "Read active tip from my node" }).click();
    await op.waitForFunction(() => /^[0-9a-f]{64}$/.test(document.getElementById("relay-tip-input").value));
    await checkAndSubmit(op, "#relay-apply-reconcile");
    await op.waitForFunction(() => document.getElementById("title").textContent === "Receipt verified at a tip");
    await audit(op, "op-confirmed");
    await snap(op, "op-confirmed");

    // Privacy, blindness, and duplicate-submit refusal assertions!
    const priv = await ask({ action: "check_privacy" });
    assert(priv.ok && priv.duplicate_submit_refused);
    // Keep the old proof, but never show its amount as currently settled.
    assert((await ask({action:"advance_tip"})).advanced);
    await cu.reload();
    await cu.getByText("Historical receipt only", {exact:true}).waitFor();
    assert.equal(await cu.locator(".confirmed-box").count(),0);
    assert(!/10,000 test sats confirmed|Complete · verified at depth/.test(await cu.locator("body").innerText()));
    await audit(cu,"s3-historical");
    await snap(cu,"s3-historical");
    assert.equal(manualFileUploads, 0, "Expected zero manual file uploads");
    assert.deepEqual(errors, [], `Browser errors: ${errors.join("; ")}`);

    interactions.total_customer_ui_mandatory =
      interactions.stage1_request_mandatory +
      interactions.stage2_approve_mandatory +
      interactions.stage3_result_mandatory;
    interactions.total_mandatory_including_signer =
      interactions.total_customer_ui_mandatory + interactions.external_signer_mandatory;

    fs.writeFileSync(
      path.join(dest, "qualification-summary.json"),
      JSON.stringify(
        {
          viewport,
          mobile,
          axeScans,
          axeCount: axeScans.length,
          interactions,
          manualFileUploads,
          errors,
          expectedRefusalErrors,
          sasMatched: opSas === cuSas,
          relayBytesAtRest: priv.relay_bytes,
          duplicateSubmitRefused: priv.duplicate_submit_refused,
          excessiveFeeRefused: true,
        },
        null,
        2,
      ) + "\n",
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
