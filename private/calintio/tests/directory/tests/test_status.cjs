const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { webcrypto, createHash } = require('node:crypto');
const vm = require('node:vm');
const script = readFileSync('status.js','utf8');
const record = JSON.parse(readFileSync('tests/fixtures/provider.json','utf8'));
const encode = items => Buffer.from(JSON.stringify(items));
async function show({items, now, inconsistent=false, failure=false}) {
  const bytes = encode(items);
  let interval = 0;
  const promise = new Promise(resolve => {
    const status = {version:'ailee-directory-status/1',generated_at:now,public_feed_sha256:inconsistent ? '0'.repeat(64) : createHash('sha256').update(bytes).digest('hex')};
    class FixedDate extends Date { static now() {return now * 1000;} }
    const target = {set textContent(value) { resolve(value); }};
    vm.runInNewContext(script, {document:{getElementById:()=>target},crypto:webcrypto,TextDecoder,Date:FixedDate,setInterval:(_,delay)=>{interval=delay;},fetch:async url=>({ok:!failure,json:async()=>status,arrayBuffer:async()=>bytes.buffer.slice(bytes.byteOffset,bytes.byteOffset+bytes.byteLength)})});
  });
  const result = await promise;
  assert.equal(interval,60000);
  return result;
}
test('dashboard displays active listing and refresh interval', async () => {
  assert.match(await show({items:[record],now:record.body.issued_at}), /1 active provider listing\(s\).*0 active request listing/);
});
test('dashboard excludes listings at the expiry boundary', async () => {
  assert.match(await show({items:[record],now:record.body.listing.entry.expires_at}), /0 active provider listing\(s\).*0 active request listing/);
});
test('dashboard identifies mismatched status and bytes', async () => {
  assert.match(await show({items:[record],now:record.body.issued_at,inconsistent:true}), /unavailable or inconsistent/);
});
test('dashboard identifies unavailable feed', async () => {
  assert.match(await show({items:[record],now:record.body.issued_at,failure:true}), /unavailable or inconsistent/);
});
