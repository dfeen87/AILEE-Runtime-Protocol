// Local preview only. No live navigation, identity or submission.
const assert = require("node:assert/strict"),
  fs = require("node:fs"),
  path = require("node:path"),
  { pathToFileURL } = require("node:url"),
  { chromium } = require("playwright");
const root = path.resolve(__dirname, "../intake"),
  dest = path.resolve(process.argv[2]);
const axe = fs.readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");
// Direct file previews must not need a cross-origin stylesheet read by axe.
const sharedStyle = fs.readFileSync(path.join(root, "review.css"), "utf8");
for (const page of ["practice.html", "directory/index.html"]) {
  const html = fs.readFileSync(path.join(root, page), "utf8");
  assert(html.includes("<style>\n" + sharedStyle + "</style>"), page + " standalone stylesheet drift");
}
const report = { sizes: [], errors: [], external: [], scans: [] };
const entry = (f) => pathToFileURL(path.join(root, f)).href;
async function audit(p, label, width) {
  assert(
    await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
    label + " overflow " + width,
  );
  if (!(await p.evaluate(() => Boolean(window.axe)))) await p.evaluate(axe);
  const v = await p.evaluate(async () =>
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
  assert.deepEqual(v, [], JSON.stringify(v).slice(0, 750));
  report.scans.push([width, label]);
}
async function main() {
  fs.mkdirSync(dest, { recursive: true });
  const browser = await chromium.launch({ channel: "chrome" });
  try {
    for (const width of [375, 1360, 320, 820]) {
      const mobile = width < 500,
        p = await browser.newPage({
          viewport: { width, height: mobile ? 812 : 930 },
          isMobile: mobile,
          hasTouch: mobile,
        });
      p.setDefaultTimeout(6000);
      p.on("pageerror", (e) => report.errors.push(e.message));
      p.on("console", (msg) => {
        if (msg.type() === "error")
          report.errors.push(msg.text());
      });
      await p.route(/^https?:/, (r) => {
        report.external.push(r.request().url());
        return r.abort();
      });
      await p.addInitScript(() =>
        Object.defineProperty(navigator, "clipboard", {
          value: { writeText: async (t) => (window.copied = t) },
        }),
      );
      const enter = async (sel) => {
        const l = p.locator(sel).first();
        await l.focus();
        await p.keyboard.press("Enter");
      };
      const menu = async (label) => {
        if (await p.locator("#menu-btn").isVisible()) await enter("#menu-btn");
        await p
          .locator("#menu")
          .getByRole("link", { name: label, exact: true })
          .press("Enter");
      };
      const snap = async (name) => {
        if (width === 375 || width === 1360)
          await p.screenshot({
            path: path.join(dest, name + "-" + width + ".png"),
          });
      };
      await p.goto(entry("index.html"));
      await p.locator("#explorer-downloads").waitFor();
      await audit(p, "home", width);
      await snap("home");
      if (width < 990) {
        await enter("#menu-btn");
        await p.keyboard.press("Tab");
        assert.equal(
          await p.evaluate(() => document.activeElement.textContent),
          "Explorer",
        );
        await audit(p, "menu", width);
        await p.keyboard.press("Escape");
        assert(await p.locator("#menu").isHidden());
        assert(
          await p
            .locator("#menu-btn")
            .evaluate((n) => n === document.activeElement),
        );
      }
      await enter('.intro a[href="#services"]');
      await enter(".choose-service");
      assert.equal(await p.evaluate(() => document.activeElement.id), "task");
      await p.fill("#task", "private title");
      await p.fill("#criteria", "private goal");
      await p.fill("#budget", "1500");
      await enter("#continue-public");
      assert.equal(await p.inputValue("#public-ceiling"), "1500");
      assert.equal(await p.inputValue("#public-driver"), "web");
      assert(
        !(await p.locator("#directory-intake").innerText()).includes(
          "private title",
        ),
      );
      await enter("#manifest-guide summary");
      await enter("[data-text=manifest-shape]");
      assert.equal(
        JSON.parse(await p.evaluate(() => window.copied)).driver,
        "web",
      );
      await enter("#to-file");
      await p
        .locator("#file")
        .setInputFiles({
          name: "sample.txt",
          mimeType: "text/plain",
          buffer: Buffer.from("abc"),
        });
      await enter("#compare");
      await p.locator("#file-tools").waitFor();
      await enter("[data-text=file-sha]");
      assert.equal(
        await p.evaluate(() => window.copied),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      );
      await p.evaluate(() => {
        navigator.clipboard.writeText = async () => {
          throw Error("clipboard unavailable");
        };
      });
      await enter("[data-text=file-sha]");
      assert.equal(
        await p.evaluate(() => getSelection().toString()),
        await p.evaluate(() => window.copied),
      );
      await enter('#file-check a[href="#manifest-guide"]');
      assert.equal(await p.inputValue("#public-digest"), "");
      await p.fill(
        "#public-digest",
        require("../catalog.json").web.manifest_sha256,
      );
      await enter("#review-button");
      await p.locator("#review-title").waitFor();
      assert.match(await p.locator("#public-next").innerText(), /2 of 5/);
      assert(await p.locator("#export-draft").isDisabled());
      await audit(p, "public-review", width);
      await enter("#edit-fields");
      await menu("Operators");
      await p.waitForURL("**/#get-involved".replace("/#", "/index.html#"));
      await p
        .locator('#menu a[aria-current][href="#get-involved"]')
        .waitFor({ state: "attached" });
      await snap("operator");
      await enter('#operator-paths a[href="#learn"]');
      assert.equal(await p.evaluate(() => document.activeElement.id), "learn");
      await menu("Directory");
      await p.locator("#feed").waitFor();
      assert.match(
        await p.locator("#directory-status").innerText(),
        /Offline example/,
      );
      await audit(p, "directory", width);
      await snap("directory");
      await enter("[data-text=lookup]");
      assert.match(await p.evaluate(() => window.copied), /discover-url/);
      await enter('a[href$="#operator-discovery"]');
      await p.locator("#offline-cmd").waitFor();
      await enter("[data-text=offline-cmd]");
      assert.match(await p.evaluate(() => window.copied), /discover-signed/);
      await menu("Private rehearsal");
      await p.locator("#run").waitFor();
      await audit(p, "practice", width);
      await snap("practice");
      assert(
        !/sign-listing|mainnet|walletprocesspsbt|\/#/.test(
          await p.locator("body").innerText(),
        ),
      );
      await enter("[data-text=run]");
      assert.equal(
        await p.evaluate(() => window.copied),
        "python3 -B rehearsal.py",
      );
      await enter('.hero-mark a[href="#operator"]');
      await enter('#operator a[href="#customer"]');
      assert.equal(new URL(p.url()).hash, "#customer");
      await menu("Explorer");
      await p.locator("#archive-tab").waitFor();
      await menu("Directory");
      await enter('a[href$="#services"].btn');
      await p.locator(".choose-service").first().waitFor();
      for (const f of ["privacy/index.html", "cursor/index.html"]) {
        await p.goto(entry(f));
        await enter('a[href$="index.html#explorer"]');
        await p.locator("#archive-tab").waitFor();
      }
      report.sizes.push(width);
      await p.close();
      console.log(
        "PASS",
        width,
        "keyboard, role paths, safe prefill, copy and fallback, public consent, directory, operator, private guide, returns",
      );
    }
    assert.deepEqual(report.errors, []);
    assert.deepEqual(report.external, []);
    fs.writeFileSync(
      path.join(dest, "tour.json"),
      JSON.stringify(report, null, 2),
    );
  } finally {
    await browser.close();
  }
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
