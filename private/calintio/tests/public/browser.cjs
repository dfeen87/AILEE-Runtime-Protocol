// Disposable local fixture run. The browser-supplied commands must equal the reviewed template before execution.
const { chromium } = require('playwright'),
  assert = require('node:assert/strict'),
  fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os'),
  http = require('node:http'),
  cp = require('node:child_process'),
  crypto = require('node:crypto');
const { pathToFileURL } = require('node:url'),
  { once } = require('node:events');
const [site, v20, v23, dest] = process.argv.slice(2).map((a) => path.resolve(a));
const root = path.resolve(__dirname, '..');
assert(!fs.existsSync(dest));
fs.mkdirSync(dest);
const dir = path.join(dest, 'records');
fs.mkdirSync(dir);
fs.mkdirSync(dest + '/proofs');
fs.mkdirSync(path.join(dir, 'listings'));
const temp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'intake-')));
const read = (f) => fs.readFileSync(f),
  obj = (f) => JSON.parse(read(f)),
  sha = (x) => crypto.createHash('sha256').update(x).digest('hex'),
  dump = (f, d) => fs.writeFileSync(f, JSON.stringify(d, null, 2) + '\n');
const at = 1798490000,
  drivers = ['web', 'history', 'custody', 'reuse', 'collective'],
  catalog = obj(path.join(root, 'fixtures.json'));
const report = {
  at,
  site: sha(read(site + '/index.html')),
  checks: [],
  screens: [],
  wcag: [],
  external: [],
  requests: [],
  errors: [],
  listings: [],
  proofs: [],
};
const pass = (s) => {
  report.checks.push(s);
  console.log('PASS', s);
};
const server = http.createServer((req, res) => {
  report.requests.push(req.method + ' ' + req.url);
  const routes = {
    '/assets/support-bitcoin-qr.png': 'assets/support-bitcoin-qr.png',
    '/': 'index.html',
    '/cursor/': 'cursor/index.html',
    '/privacy/': 'privacy/index.html',
    '/favicon.svg': 'favicon.svg',
  };
  if (req.method !== 'GET' || !Object.hasOwn(routes, req.url)) {
    res.writeHead(404);
    res.end();
    return;
  }
  res.writeHead(200, {
    'Content-Type': req.url.endsWith('.png')
      ? 'image/png'
      : req.url === '/favicon.svg'
        ? 'image/svg+xml'
        : 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(read(path.join(site, routes[req.url])));
});
let base, browser;
const buyer = temp + '/buyer',
  provider = temp + '/provider',
  env = (home) => ({
    HOME: home,
    PATH: temp + ':' + path.dirname(v23) + ':/usr/bin:/bin',
    AILEE_HOME: home + '/.calintio-requester',
  });
function run(home, ...args) {
  return cp.execFileSync(v23, args, { env: env(home), cwd: home, encoding: 'utf8', timeout: 20000 });
}
function shell(id, script) {
  assert.match(id, /^[0-9a-f]{64}$/);
  const fixed = [
    '(',
    '  set -euC',
    '  umask 077',
    '  test "$(ailee-verify --version)" = "ailee-verify 2.4.0" || { echo "Install AILEE Verify 2.4.0"; exit 1; }',
    '  export AILEE_HOME="$HOME/.calintio-requester"',
    '  if [ ! -e "$AILEE_HOME" ]; then',
    '    ailee-verify service init requester --network mainnet',
    '  fi',
    '  ailee-verify operator-status',
    '  ailee-verify service sign-listing unsigned-' +
      id +
      '.json --issued-at "$(date +%s)" > signed-' +
      id +
      '.json',
    ')',
  ].join('\n');
  assert.equal(script, fixed);
  return cp.execFileSync('/bin/sh', ['-c', script], {
    cwd: buyer,
    env: env(buyer),
    encoding: 'utf8',
    timeout: 20000,
  });
}
async function page(w = 1440, h = 990, js = true) {
  const c = await browser.newContext({
    viewport: { width: w, height: h },
    javaScriptEnabled: js,
    acceptDownloads: true,
    serviceWorkers: 'block',
    reducedMotion: 'reduce',
  });
  await c.route('**/*', (r) => {
    const q = r.request(),
      u = new URL(q.url());
    if (['blob:', 'file:'].includes(u.protocol)) return r.continue();
    if (u.origin !== base || q.method() !== 'GET' || u.search || q.postData()) {
      report.external.push([u.origin, q.method()]);
      return r.abort();
    }
    return r.continue();
  });
  const p = await c.newPage();
  p.setDefaultTimeout(4500);
  p.on('pageerror', (e) => {
    console.log(e.message);
    report.errors.push(e.message);
  });
  p.on('console', (m) => {
    if (m.type() === 'error') {
      console.log(m.text().slice(0, 170));
      report.errors.push(m.text().slice(0, 170));
    }
  });
  await p.clock.setFixedTime(new Date(at * 1000));
  return p;
}
async function snap(p, label, where = '#directory-intake', shot = true, scan = true) {
  await p.locator(where).evaluate((e) => e.scrollIntoView({ block: 'start' }));
  const w = await p.evaluate(() => [innerWidth, document.documentElement.scrollWidth]);
  report.screens.push([label, ...w]);
  assert.equal(w[0], w[1], label);
  if (shot) await p.screenshot({ path: dest + '/' + label + '.png' });
  if (scan) {
    await p.evaluate(fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8'));
    const v = await p.evaluate(async () =>
      (
        await axe.run({ runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] } })
      ).violations.map((x) => [x.id, x.nodes.map((n) => [n.target, n.failureSummary])]),
    );
    report.wcag.push([label, v]);
    if (v.length) console.log('AXE', JSON.stringify(v).slice(0, 460));
  }
}
async function download(p, button, target) {
  const [dl] = await Promise.all([p.waitForEvent('download'), p.click(button)]);
  const name = dl.suggestedFilename();
  assert.equal(path.basename(name), name);
  const f = target || path.join(buyer, name);
  await dl.saveAs(f);
  return [name, read(f)];
}
async function put(p, selector, data) {
  await p.setInputFiles(selector, {
    name: 'local.json',
    mimeType: 'application/json',
    buffer: Buffer.isBuffer(data) ? data : Buffer.from(JSON.stringify(data)),
  });
}
async function until(p, sel, part) {
  try {
    await p.locator(sel).filter({ hasText: part }).first().waitFor({ state: 'visible' });
  } catch (e) {
    console.log(
      'EXPECTED',
      part,
      await p.textContent(sel),
      'STATUS',
      await p.textContent('#listing-status'),
      await p.textContent('#intake-state'),
    );
    throw e;
  }
}
async function free(p) {
  assert.equal(await p.locator('#replay').count(), 0);
  assert.equal(await p.locator('#request-body, #node-link').count(), 0);
  for (const [chip, qs] of [
    [
      'capture-match',
      [
        'capture-match',
        'capture-receipt',
        'capture-limit',
        'site',
        'freshness',
        'heartbeat',
        'bitcoin',
        'current',
      ],
    ],
    ['match', ['match', 'receipt', 'publisher', 'bitcoin']],
  ]) {
    await p.click('[data-q=' + chip + ']');
    for (const q of qs) {
      const kind = chip === 'match' ? 'web' : q.startsWith('capture-') ? 'observation' : 'continuity';
      await p.selectOption('#explorer-question', q);
      await p.click('#explorer-submit');
      await p.locator('#explorer-downloads').waitFor();
      const ok =
        !['capture-limit', 'publisher', 'current'].includes(q) && !(kind === 'web' && q === 'bitcoin');
      await p
        .getByText(ok ? 'Recorded · Check passed' : 'Recorded · Claim unqualified', { exact: true })
        .first()
        .waitFor();
      await p.click('#inspect');
      if (!(await p.isVisible('#explorer-json')))
        await p.click('#inspection details:has(#explorer-json) summary');
      assert(await p.isVisible('#explorer-json'));
      const raw = read(site + '/assets/explorer/' + kind + '-report.json');
      assert.equal(await p.textContent('#explorer-json'), raw.toString());
      if (['capture-match', 'site', 'match'].includes(q)) {
        assert.deepEqual((await download(p, '#explorer-report', temp + '/report'))[1], raw);
        const zip = (await download(p, '#explorer-package', temp + '/proof'))[1];
        assert.equal(sha(zip), obj(root + '/proofs.json')[kind]);
        fs.writeFileSync(dest + '/proofs/' + kind + '.zip', zip);
        report.proofs.push({ kind, zip_sha256: sha(zip), report_sha256: sha(raw) });
      }
    }
  }
  await p.click('#next-action a.intake-start');
  assert.equal(new URL(p.url()).hash, '#request');
  pass(
    '12 recorded questions including 4 unqualified claims, three ZIPs and reports byte-exact, request link',
  );
  await p.click('#file-tab');
  const data = Buffer.from('local-file-only');
  await p.setInputFiles('#file', { name: 'example.txt', mimeType: 'text/plain', buffer: data });
  for (const [val, msg] of [
    ['', 'Calculated'],
    [sha(data), 'Exact digest match'],
    ['0'.repeat(64), 'Digest mismatch'],
    [sha(data) + 'f', 'Use 64'],
  ]) {
    await p.fill('#digest', val);
    await p.click('#compare');
    await until(p, '#file-result', msg);
  }
  await p.setInputFiles('#file', {
    name: 'limit.bin',
    mimeType: 'application/octet-stream',
    buffer: Buffer.alloc(16777217),
  });
  await p.click('#compare');
  await until(p, '#file-result', '16 MiB');
  await p.click('#archive-tab');
  assert.equal(await p.inputValue('#file'), '');
  pass('Local file calculation, equality, mismatch, malformed digest, size refusal and reset');
}
async function main() {
  fs.mkdirSync(buyer, { mode: 0o700 });
  fs.mkdirSync(provider, { mode: 0o700 });
  fs.writeFileSync(temp + '/date', '#!/bin/sh\n[ "$1" = +%s ] || exit 2\necho ' + at + '\n', { mode: 0o700 });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  base = 'http://127.0.0.1:' + server.address().port;
  browser = await chromium.launch({ channel: 'chrome', headless: true });
  report.browser = browser.version();
  const p = await page();
  await p.goto(base + '/');
  await snap(p, 'home', 'body');
  await free(p);
  await snap(p, 'explorer', '#explorer');
  if (process.env.EXPLORER_ONLY === "1") {
    const phone = await page(375,812);
    await phone.goto(base+'/');
    await free(phone);
    await snap(phone,'mobile-explorer','#explorer');
    assert.equal(report.proofs.length,6);
    assert.deepEqual(report.external,[]);
    assert.deepEqual(report.errors,[]);
    assert(report.wcag.every(row => row[1].length===0));
    report.passed=true;
    return;
  }
  await snap(p, 'private-brief', '#request');
  await snap(p, 'desktop');
  const fixtureKey = JSON.parse(
    run(provider, 'service', 'init', 'fixtureprovider', '--network', 'mainnet'),
  ).key;
  dump(provider + '/offer.json', {
    kind: 'provider',
    entry: {
      provider_id: fixtureKey,
      opt_in: true,
      capacity: 5,
      expires_at: at + 3600,
      offers: drivers.map((driver) => ({ driver, quote_sat: 120 })),
    },
  });
  fs.writeFileSync(
    dir + '/provider.json',
    run(provider, 'service', 'sign-listing', 'offer.json', '--issued-at', String(at)),
  );
  let key, last;
  for (const [i, d] of drivers.entries()) {
    if (i === 1) {
      await p.setViewportSize({ width: 390, height: 844 });
      await snap(p, 'mobile');
    }
    if (i === 2) {
      await p.setViewportSize({ width: 320, height: 720 });
      await snap(p, 'narrow', '#directory-intake', false);
    }
    if (i === 3) await p.setViewportSize({ width: 820, height: 920 });
    if (i === 4) await p.setViewportSize({ width: 1440, height: 990 });
    await p.locator('.choose-service').nth(i).click();
    await p.fill('#task', 'private-sample-' + d);
    await p.fill('#criteria', 'internal-criteria-only');
    await p.fill('#budget', '140');
    const brief = (await download(p, '#brief button[type=submit]', temp + '/brief'))[1].toString();
    assert(brief.includes('private-sample-' + d) && brief.includes('internal-criteria-only'));
    await p.click('#continue-public');
    assert.equal(await p.inputValue('#public-driver'), d);
    if (i === 1) await snap(p, 'mobile-brief', '#request');
    assert.equal(await p.inputValue('#public-ceiling'), '140');
    await p.click('#clear-brief');
    for (const field of ['task', 'criteria', 'budget']) assert.equal(await p.inputValue('#' + field), '');
    assert.equal(await p.inputValue('#public-driver'), d);
    assert.equal(await p.inputValue('#public-ceiling'), '140');
    const fixture = catalog[d];
    await p.click('#manifest-guide summary');
    if (i === 3) await snap(p, 'tablet', '#manifest-guide', false);
    const shape = JSON.parse(await p.textContent('#manifest-shape'));
    for (const k of ['files', 'pins'])
      assert.deepEqual(Object.keys(shape[k]).sort(), Object.keys(fixture.manifest[k]).sort());
    assert.equal(
      await p.textContent('#manifest-command'),
      'ailee-verify service exchange manifest manifest.json',
    );
    dump(buyer + '/manifest.json', fixture.manifest);
    const raw = run(buyer, 'service', 'exchange', 'manifest', 'manifest.json');
    const commitment = JSON.parse(raw);
    assert.equal(commitment.evidence_sha256, fixture.manifest_sha256);
    fs.writeFileSync(dir + '/' + d + '-commitment.json', raw);
    await p.click('#manifest-guide summary');
    if (i === 0) {
      for (const [field, value, msg] of [
        ['digest', 'bad', '64 lowercase'],
        ['digest', JSON.stringify({ ...commitment, required_true: 'replay_verified' }), 'different driver'],
        ['digest', JSON.stringify({ ...commitment, extra: 1 }), 'extra fields'],
        ['ceiling', '1000000001', 'quote ceiling'],
        ['ceiling', '1e2', 'quote ceiling'],
        ['hours', '169', '1–168'],
        ['hours', '0', '1–168'],
      ]) {
        await p.fill('#public-digest', raw);
        await p.fill('#public-ceiling', '140');
        await p.fill('#public-' + field, value);
        await p.click('#review-button');
        await until(p, '#listing-status', msg);
        assert(await p.isHidden('#review-fields'));
      }
      await p.fill('#public-hours', '168');
      await p.fill('#public-digest', commitment.evidence_sha256);
      await p.click('#review-button');
      await until(p, '#review-notice', 'digest alone');
      await p.check('#public-consent');
      await p.click('#edit-fields');
      assert(!(await p.isChecked('#public-consent')));
      pass(
        'Driver or shape mismatch, malformed digest, lifetime and amount boundaries, digest-only warning, edit clears consent',
      );
    }
    await p.fill('#public-hours', '1');
    await p.fill('#public-digest', raw);
    await p.click('#review-button');
    await until(p, '#intake-state', 'Unsigned · review');
    assert(await p.isDisabled('#export-draft'));
    assert.equal(await p.locator('#review-values dt').count(), 6);
    if (i < 3) await snap(p, d + '-review', '#review-fields', i < 2);
    await p.check('#public-consent');
    const [name, bytes] = await download(p, '#export-draft');
    const unsigned = JSON.parse(bytes),
      id = unsigned.entry.request_id;
    assert.equal(name, 'unsigned-' + id + '.json');
    assert.deepEqual(unsigned, {
      kind: 'request',
      entry: {
        request_id: id,
        driver: d,
        evidence_sha256: fixture.manifest_sha256,
        max_quote_sat: 140,
        expires_at: at + 3600,
        opt_in: true,
      },
    });
    fs.writeFileSync(dir + '/' + d + '-unsigned.json', bytes);
    const script = await p.textContent('#sign-commands');
    const log = shell(id, script);
    const local = JSON.parse(run(buyer, 'operator-status'));
    assert.equal(local.network, 'mainnet');
    const pub = local.operator_public_key;
    assert.match(pub, /^[a-f0-9]{64}$/);
    assert(log.includes(pub));
    if (key) assert.equal(pub, key);
    else {
      key = pub;
      assert.notEqual(key, fixtureKey);
      dump(dir + '/pins.json', {
        version: 'ailee-discovery-trust/1',
        network: 'mainnet',
        providers: [fixtureKey],
        requesters: [key],
      });
    }
    const signed = read(buyer + '/signed-' + id + '.json'),
      o = JSON.parse(signed);
    assert.deepEqual(o.body.listing, unsigned);
    assert.equal(o.body.issuer_key, key);
    assert.equal(o.body.issued_at, at);
    assert(signed.length <= 16384);
    if (i === 0) {
      await snap(p, 'signing', '#sign-guide');
      await p.fill('#requester-key', fixtureKey);
      await put(p, '#signed-file', signed);
      await p.click('#verify-signed');
      await until(p, '#listing-status', 'issuer does not match');
      await p.fill('#requester-key', key);
      dump(buyer + '/changed.json', { ...unsigned, entry: { ...unsigned.entry, max_quote_sat: 141 } });
      const signedOther = JSON.parse(
        run(buyer, 'service', 'sign-listing', 'changed.json', '--issued-at', String(at)),
      );
      const cases = [
        [signedOther, 'reviewed draft'],
        [Buffer.alloc(16385), 'size limit'],
        [Buffer.from('{'), 'complete native'],
        [Buffer.from(signed.toString().replace('"body":', '"body":{},"body":')), 'unique fields'],
        [{ ...o, signature: '0'.repeat(128) }, 'signature did not verify'],
        [{ ...o, body: { ...o.body, network: 'regtest' } }, 'mainnet-labeled'],
        [{ ...o, body: { ...o.body, issued_at: at + 1 } }, 'clock'],
        [
          {
            ...o,
            body: { ...o.body, listing: { ...unsigned, entry: { ...unsigned.entry, max_quote_sat: 141 } } },
          },
          'reviewed draft',
        ],
      ];
      for (const [b, m] of cases) {
        await put(p, '#signed-file', b);
        await p.click('#verify-signed');
        await until(p, '#listing-status', m);
        assert(await p.isHidden('#signed-result'));
        assert(await p.isDisabled('#prepare-submit'));
      }
      pass(
        'Wrong issuer, oversize, malformed, duplicate keys, invalid signature, regtest, future timestamp and draft conflict refused',
      );
    }
    await p.fill('#requester-key', key);
    await put(p, '#signed-file', signed);
    await p.click('#verify-signed');
    await until(p, '#intake-state', 'Signature checked');
    await until(p, '#signed-detail', 'All six fields');
    assert((await p.textContent('#signed-values')).includes(sha(signed)));
    assert(await p.isDisabled('#prepare-submit'));
    assert(await p.isHidden('#submit-guide'));
    if (i <= 1) await snap(p, d + '-signed', '#signed-result');
    await p.check('#publication-consent');
    await p.click('#prepare-submit');
    await until(p, '#submit-guide', 'Nothing was sent');
    const file = await p.textContent('#listing-path');
    assert.equal(file, 'listings/request-' + id + '.json');
    const [finalName, checked] = await download(p, '#save-signed', dir + '/' + file);
    assert.equal(finalName, path.basename(file));
    assert.deepEqual(checked, signed);
    assert(!checked.toString().includes('private-sample'));
    if (i <= 2) await snap(p, d + '-submit', '#submit-guide', i < 2);
    report.listings.push({
      driver: d,
      public_path: file,
      file_sha256: sha(checked),
      unsigned_sha256: sha(bytes),
      state: await p.textContent('#intake-state'),
    });
    pass(
      d +
        ' private brief, native manifest, consent, signing instructions, local signature and draft check, review consent and identical file',
    );
    if (i < 4) {
      await p.uncheck('#publication-consent');
      assert(await p.isHidden('#submit-guide'));
      await p.click('#reset-listing');
      assert.equal(await p.inputValue('#requester-key'), '');
      assert.equal(await p.inputValue('#public-digest'), '');
    }
    last = signed;
  }
  const built = dest + '/build';
  cp.execFileSync('python3', ['-B', path.join(__dirname, 'replay.py'), v20, v23, dir, built], {
    stdio: 'inherit',
    timeout: 90000,
  });
  await p.click('#snapshot-check summary');
  const altered = obj(built + '/plan.json');
  altered.matches.find((x) => x.driver === 'collective').proposed_quote_sat = 141;
  const conflict = obj(built + '/assembled/feed.json');
  conflict.find((x) => x.body.listing.entry.driver === 'collective').body.listing.entry.max_quote_sat = 1;
  report.snapshot_messages = [];
  for (const [value, part] of [
    [Buffer.alloc(1048577), 'size limit'],
    [read(built + '/withdrawn/feed.json'), 'No matching request ID'],
    [conflict, 'different or duplicate'],
    [read(built + '/assembled/feed.json'), 'Exact signed listing found'],
    [read(built + '/without-provider.json'), 'no match for your ID'],
    [altered, 'conflicts'],
    [read(built + '/plan.json'), 'Proposed match'],
  ]) {
    await put(p, '#snapshot-file', value);
    await until(p, '#snapshot-result', part);
    report.snapshot_messages.push(await p.textContent('#snapshot-result'));
    assert.equal(await p.textContent('#intake-state'), 'Signature checked');
  }
  await snap(p, 'local-match', '#snapshot-check', true);
  pass(
    'Local comparison of mixed feed, withdrawal, empty and matched plans, oversized and conflicting inputs. No browser approval or submission claim',
  );
  await p.fill('#requester-key', fixtureKey);
  assert(await p.isHidden('#signed-result'));
  assert(await p.isHidden('#submit-guide'));
  assert.equal(await p.textContent('#snapshot-result'), '');
  await p.click('#reset-listing');
  await p.click('#resume-signed');
  await p.fill('#requester-key', key);
  await put(p, '#signed-file', last);
  await p.click('#verify-signed');
  await until(p, '#signed-detail', 'No prior draft');
  assert(!(await p.isChecked('#publication-consent')));
  await p.check('#publication-consent');
  await p.click('#prepare-submit');
  await p.clock.setFixedTime(new Date((at + 3600) * 1000));
  const prev = (await p.context().pages()).length;
  await p.click('#save-signed');
  await until(p, '#intake-state', 'Expired');
  assert(await p.isHidden('#submit-guide'));
  await p.click('#resume-signed');
  await p.fill('#requester-key', key);
  await put(p, '#signed-file', last);
  await p.click('#verify-signed');
  await until(p, '#listing-status', 'has expired');
  assert(await p.isHidden('#signed-result'));
  assert.equal((await p.context().pages()).length, prev);
  pass('Changing a key invalidates consent, standalone recheck, expiry blocks save and import');
  await p.click('#reset-listing');
  await p.locator('#manifest-guide summary').focus();
  await p.keyboard.press('Enter');
  await p.locator('#manifest-command').waitFor();
  await p.keyboard.press('Enter');
  assert(await p.isHidden('#manifest-command'));
  await p.fill('#public-ceiling', '150');
  await p.fill('#public-digest', catalog.web.manifest_sha256);
  await p.locator('#review-button').focus();
  await p.keyboard.press('Enter');
  const active = () => p.evaluate(() => document.activeElement.id);
  assert.equal(await active(), 'review-title');
  await p.locator('#public-consent').focus();
  await p.keyboard.press('Space');
  await p.keyboard.press('Tab');
  assert.equal(await active(), 'export-draft');
  await p.keyboard.press('Tab');
  await p.keyboard.press('Enter');
  assert.equal(await active(), 'choose-heading');
  assert(!(await p.isChecked('#public-consent')));
  await p
    .locator('a[href="#withdraw"]')
    .first()
    .evaluate((a) => {
      if (a.closest('details')) a.closest('details').open = true;
    });
  await p.click('a[href="#withdraw"]');
  assert(await p.locator('#withdraw').evaluate((e) => e.open));
  await p.click('#operator-discovery summary');
  await snap(p, 'operator', '#operator-discovery', false);
  assert.deepEqual(
    await p.evaluate(() => [localStorage.length, sessionStorage.length, document.cookie, location.search]),
    [0, 0, '', ''],
  );
  assert.deepEqual(await p.context().cookies(), []);
  assert.equal(await p.locator('a[href^="bitcoin:"],iframe,[action]').count(), 0);
  const links = await p.evaluate(() =>
    Array.from(document.querySelectorAll('a[href^="#"]'))
      .map((a) => a.hash.substring(1))
      .filter((id) => id && !document.getElementById(id)),
  );
  assert.deepEqual(links, []);
  pass(
    'Keyboard disclosure, focus, consent, edit, no stored session, no payment URI or form endpoint, internal links',
  );
  for (const path of ['/privacy/', '/cursor/']) assert.equal((await p.goto(base + path)).status(), 200);
  await p.context().close();
  const off = await page(390, 844, false);
  await off.goto(base + '/');
  assert(await off.isDisabled('#review-button'));
  assert(await off.isDisabled('#continue-public'));
  await off.locator('#directory-intake noscript a').waitFor();
  await off.locator('noscript a[download]').first().waitFor();
  await snap(off, 'js-off', '#directory-intake', false, false);
  await off.context().close();
  const flat = await page(390, 844);
  await flat.goto(pathToFileURL(site + '/index.html').href);
  await flat.locator('#explorer-downloads').waitFor();
  assert.equal(
    sha((await download(flat, '#explorer-package', temp + '/direct.zip'))[1]),
    obj(root + '/proofs.json').observation,
  );
  await flat.click('#resume-signed');
  await flat.fill('#requester-key', key);
  await put(flat, '#signed-file', last);
  await flat.click('#verify-signed');
  await until(flat, '#intake-state', 'Signature checked');
  await snap(flat, 'direct-file', '#signed-result', false);
  await flat.evaluate(() => Object.defineProperty(crypto, 'subtle', { value: undefined }));
  await flat.click('#verify-signed');
  await until(flat, '#listing-status', 'unavailable');
  assert(await flat.isHidden('#submit-guide'));
  assert(await flat.isHidden('#signed-result'));
  await flat.context().close();
  pass(
    'Privacy and Cursor pages, JavaScript-off guidance, direct open ZIP and signature check, unavailable Ed25519 fails closed',
  );
  assert.equal(new Set(report.listings.map((x) => x.public_path)).size, 5);
  assert.deepEqual(report.external, []);
  assert.deepEqual(report.errors, []);
  assert(report.wcag.every((x) => x[1].length === 0));
  assert(
    report.requests.every((q) =>
      /^GET \/(?:favicon\.svg|assets\/support-bitcoin-qr\.png|privacy\/|cursor\/)?$/.test(q),
    ),
  );
  pass(
    'All observed HTTP requests were bounded static loopback GETs. No external attempt, POST, query, page error or flagged WCAG A/AA violation',
  );
  report.passed = true;
}
main()
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  })
  .finally(async () => {
    if (browser) await browser.close();
    server.close();
    fs.rmSync(temp, { recursive: true, force: true });
    dump(dest + '/results.json', report);
  });
