const fs = require("node:fs"),
  assert = require("node:assert/strict"),
  path = require("node:path");
const mobile = !!process.env.MOBILE;
const viewport = mobile
  ? { width: 375, height: 812 }
  : { width: 1360, height: 1000 };
const axe = fs.readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");
const checks = [],
  events = [],
  errors = [];
const marks = new Set();
async function start(browser, url, wait = "#pair") {
  const page = await browser.newPage({
    viewport,
    acceptDownloads: true,
    isMobile: mobile,
    hasTouch: mobile,
  });
  page.setDefaultTimeout(12000);
  page.on("pageerror", (e) => errors.push(e.message));
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", {
      value: {
        writeText: async (v) => {
          window.copied = v;
        },
      },
    });
  });
  await page.route("**/*", (route) => {
    const u = new URL(route.request().url());
    if (u.origin !== new URL(url).origin) {
      errors.push("Unexpected off-origin request");
      return route.abort();
    }
    if (u.pathname === "/decision") events.push("decision");
    return route.continue();
  });
  await page.goto(url);
  await page.locator(wait).waitFor();
  assert.equal(
    (await page.request.get(new URL(url).origin + "/state")).status(),
    403,
  );
  return page;
}
const state = (p) => p.evaluate(() => api("state"));
async function check(p, label, scan = true) {
  const current = p.locator("#progress li[aria-current=step]");
  assert.equal(await p.locator("#progress li").count(), 7);
  assert.equal(await current.count(), 1);
  const num = await current.locator(".num").textContent();
  assert(
    (await p.locator("#stepLabel").innerText()).includes(
      "Step " + num + " of 7",
    ),
  );
  assert.match(await p.locator("#next").innerText(), /^Next[^]*\w/);
  marks.add(num);
  assert(
    await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
    label + " overflows",
  );
  if (mobile && label === "pair") {
    await p.locator("#all-steps").press("Enter");
    assert.equal(
      await p.locator("#all-steps").getAttribute("aria-expanded"),
      "true",
    );
    assert.equal(await p.locator("#progress.expanded li .label").count(), 7);
    assert(
      await p.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    await p.locator("#all-steps").press("Enter");
  }
  if (!scan) return;
  if (!(await p.evaluate(() => !!window.axe))) await p.evaluate(axe);
  const problems = await p.evaluate(async () =>
    (
      await window.axe.run(document, {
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
  assert.deepEqual(
    problems,
    [],
    label + " " + JSON.stringify(problems).slice(0, 1200),
  );
  checks.push(label);
}
async function copy(p, name, val) {
  let b = p.getByRole("button", { name: "Copy " + name, exact: true });
  await b.focus();
  await p.keyboard.press("Enter");
  assert.equal(await p.evaluate(() => window.copied), val);
}
async function download(p, name, file) {
  const [dl] = await Promise.all([
    p.waitForEvent("download"),
    p.getByText("Save " + name, { exact: true }).click(),
  ]);
  assert.equal(dl.suggestedFilename(), name);
  await dl.saveAs(file);
}
async function step(p, id, vals = {}, reject = false) {
  const f = p.locator("form#" + id);
  await f.waitFor();
  assert(await f.locator("button").isDisabled());
  for (const [k, v] of Object.entries(vals)) {
    const inp = f.locator("[name=" + k + "]");
    if (k === "file") {
      if (!reject)
        assert(
          (await f.locator(".input-guide").textContent()).includes(
            path.basename(v),
          ),
        );
      await inp.setInputFiles(v);
    } else await inp.fill(String(v));
  }
  const box = f.locator("[type=checkbox]");
  await box.focus();
  await p.keyboard.press("Space");
  assert(await box.isChecked());
  if (id === "pair") {
    await f.locator("input[name=peer]").fill(vals.peer.slice(0, 63));
    assert(!(await box.isChecked()));
    await f.locator("input[name=peer]").fill(vals.peer);
    await p.keyboard.press("Tab");
    await p.keyboard.press("Space");
  }
  await p.keyboard.press("Tab");
  assert(
    await f
      .locator("button")
      .evaluate(
        (x) => x === document.activeElement && x.matches(":focus-visible"),
      ),
  );
  const [resp] = await Promise.all([
    p.waitForResponse((r) => r.url().endsWith("/decision")),
    p.keyboard.press("Enter"),
  ]);
  const res = await resp.json();
  if (reject) {
    assert(!resp.ok());
    await p.locator("#error").waitFor();
    return res;
  }
  assert(resp.ok(), JSON.stringify(res));
  await p.waitForFunction(
    (stage) => document.getElementById("title").textContent === pages[stage][1],
    res.stage,
  );
  return res;
}
async function builder(p, s, folder, dir) {
  const before = events.length;
  await copy(p, "Counterpart public key", s.peer);
  await copy(p, "Manifest SHA-256", s.evidence_sha256);
  await p.evaluate(() => {
    navigator.clipboard.writeText = async () => {
      throw Error("unavailable");
    };
  });
  await p.getByRole("button", { name: "Copy Manifest SHA-256" }).click();
  assert.equal(
    await p.evaluate(() => getSelection().toString()),
    s.evidence_sha256,
  );
  const open = p.getByRole("button", {
    name: "Open private request builder",
    exact: true,
  });
  async function go() {
    await open.focus();
    const [r] = await Promise.all([
      p.waitForResponse((r) => r.url().endsWith("/builder")),
      p.keyboard.press("Enter"),
    ]);
    await p.locator("#limits").waitFor();
    assert(
      r.headers()["content-security-policy"].includes("connect-src 'none'"),
    );
    assert.equal(
      new URL(p.url()).hash,
      "#" + s.driver + "/" + s.evidence_sha256,
    );
    assert.equal(p.context().pages().length, 1);
  }
  await go();
  await p.locator("#back").press("Enter");
  await open.waitFor();
  await go();
  const text = await p.locator("body").innerText();
  assert(
    !/mainnet|broadcast|submit|walletprocess|service exchange|sign request|public directory/i.test(
      text,
    ),
  );
  for (const v of [
    s.peer,
    s.key,
    s.address,
    ...Object.values(s.manifest.files),
  ])
    assert(!text.includes(v), "Unexpected case detail in builder: " + v);
  assert(text.includes(s.evidence_sha256));
  assert.deepEqual(
    await p.evaluate(() =>
      performance
        .getEntriesByType("resource")
        .map((x) => new URL(x.name).pathname)
        .filter(
          (v) =>
            !["/builder.js", "/common.js", "/app.css", "/favicon.ico"].includes(
              v,
            ),
        ),
    ),
    [],
  );
  if (dir) await check(p, "builder");
  await p.locator("#ceiling").fill("545");
  await p.keyboard.press("Enter");
  await p.locator("#error").waitFor();
  assert(await p.locator("#saveDraft").isHidden());
  await p.locator("#ceiling").fill("10500");
  await p.keyboard.press("Tab");
  await p.keyboard.press("Tab");
  await p.keyboard.press("Enter");
  await p.locator("#review").waitFor();
  assert(await p.locator("#saveDraft").isDisabled());
  await p.locator("#draftConsent").check();
  await p.locator("#edit").press("Enter");
  await p.locator("#limits button").press("Enter");
  await p.locator("#review").waitFor();
  assert(!(await p.locator("#draftConsent").isChecked()));
  assert(await p.locator("#saveDraft").isDisabled());
  if (dir) {
    await check(p, "draft-review");
    await p.screenshot({ path: path.join(dir, "builder.png"), fullPage: true });
  }
  await p.keyboard.press("Tab");
  await p.keyboard.press("Space");
  await p.keyboard.press("Tab");
  assert(
    await p.locator("#saveDraft").evaluate((x) => x === document.activeElement),
  );
  const [dl] = await Promise.all([
    p.waitForEvent("download"),
    p.keyboard.press("Enter"),
  ]);
  assert.equal(dl.suggestedFilename(), "unsigned-request.json");
  const file = path.join(folder, dl.suggestedFilename());
  await dl.saveAs(file);
  const draft = JSON.parse(fs.readFileSync(file, "utf8"));
  assert.deepEqual(Object.keys(draft).sort(), ["entry", "kind"]);
  const { request_id, expires_at } = draft.entry;
  assert.match(request_id, /^[0-9a-f]{64}$/);
  assert(Math.abs(expires_at - Date.now() / 1000 - 3600) < 30);
  assert.deepEqual(draft, {
    kind: "request",
    entry: {
      driver: s.driver,
      evidence_sha256: s.evidence_sha256,
      request_id,
      expires_at,
      max_quote_sat: 10500,
      opt_in: true,
    },
  });
  await p.locator("#return").press("Enter");
  await open.waitFor();
  assert.equal((await state(p)).revision, s.revision);
  assert.equal(events.length, before);
  return file;
}
module.exports = {
  start,
  state,
  step,
  check,
  download,
  copy,
  builder,
  checks,
  events,
  marks,
  errors,
  viewport,
};
