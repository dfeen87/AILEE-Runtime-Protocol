const { chromium } = require("playwright"),
  path = require("node:path"),
  { pathToFileURL } = require("node:url"),
  fs = require("node:fs"),
  assert = require("node:assert/strict");
(async () => {
  const [driver, digest, ceiling, file] = process.argv.slice(2);
  const b = await chromium.launch({ channel: "chrome", headless: true });
  try {
    const page = await b.newPage({ acceptDownloads: true });
    await page.route("**/*", (r) =>
      r.request().url().startsWith("file:") ? r.continue() : r.abort(),
    );
    page.setDefaultTimeout(5000);
    await page.goto(
      pathToFileURL(path.resolve(__dirname, "../intake/index.html")).href,
    );
    await page.selectOption("#public-driver", driver);
    await page.fill("#public-digest", digest);
    await page.fill("#public-ceiling", ceiling);
    await page.fill("#public-hours", "1");
    await page.click("#review-button");
    await page.check("#public-consent");
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.click("#export-draft"),
    ]);
    await download.saveAs(file);
    const entry = JSON.parse(fs.readFileSync(file)).entry;
    assert.equal(entry.driver, driver);
    assert.equal(entry.evidence_sha256, digest);
    assert.equal(entry.max_quote_sat, Number(ceiling));
  } finally {
    await b.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
