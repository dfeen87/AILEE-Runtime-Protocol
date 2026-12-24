// This profile reports two public HTTPS endpoints, not independent consensus validation.
export const SOURCES = Object.freeze([
  Object.freeze({ name: 'mempool.space', base: 'https://mempool.space/api' }),
  Object.freeze({ name: 'blockstream.info', base: 'https://blockstream.info/api' }),
]);
export const INTERVAL = 300_000;
export const MAX_AGE = 900_000;
export const HISTORY_LIMIT = 12;
export const RETENTION = 7 * 24 * 60 * 60_000;
export const SCOPE = 'THIRD_PARTY_REPORTED_MAINNET_OBSERVATION_ONLY';
const hash = x => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x);
const height = x => Number.isSafeInteger(x) && x >= 0 && x <= 100_000_000;
const timestamp = x => Number.isSafeInteger(x) && x >= 0 && x < 10_000_000_000;
const epochMs = x => Number.isSafeInteger(x) && x >= 0 && x < 10_000_000_000_000;
const errors = new Set(['HTTP_ERROR', 'INVALID_RESPONSE', 'TIMEOUT_OR_NETWORK']);
const outcomes = new Set(['NO_COMPARABLE_PREVIOUS','SAME_REPORTED_TIP','REPORTED_DIRECT_EXTENSION',
  'GAP_OR_NONADJACENT_SAMPLE','POSSIBLE_REORGANIZATION','UNCLASSIFIED']);
const failure = code => Object.assign(new Error(code), { code });

async function boundedText(fetcher, url, maxBytes) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  let reader;
  try {
    const response = await fetcher(url, {
      method: 'GET', redirect: 'error', signal: controller.signal,
      headers: { Accept: 'application/json, text/plain' },
    });
    if (!response.ok) throw failure('HTTP_ERROR');
    const length = response.headers.get('content-length');
    if (length !== null && (!/^\d+$/.test(length) || Number(length) > maxBytes))
      throw failure('INVALID_RESPONSE');
    if (!response.body) throw failure('INVALID_RESPONSE');
    reader = response.body.getReader();
    let size = 0, text = '';
    const decoder = new TextDecoder('utf-8', { fatal: true });
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      size += part.value.byteLength;
      if (size > maxBytes) throw failure('INVALID_RESPONSE');
      text += decoder.decode(part.value, { stream: true });
    }
    return text + decoder.decode();
  } catch (e) {
    if (controller.signal.aborted) throw failure('TIMEOUT_OR_NETWORK');
    if (errors.has(e?.code)) throw e;
    throw failure(e instanceof TypeError ? 'TIMEOUT_OR_NETWORK' : 'INVALID_RESPONSE');
  } finally {
    clearTimeout(timer);
    if (reader) { try { await reader.cancel(); } catch {} }
  }
}
export function normalizeBlock(value, expected) {
  if (!value || !hash(expected) || value.id !== expected || !height(value.height)
    || !timestamp(value.timestamp) || !hash(value.previousblockhash))
    throw failure('INVALID_RESPONSE');
  return { hash: expected, height: value.height, previous_hash: value.previousblockhash,
    block_timestamp_s: value.timestamp };
}
export async function readProvider(source, fetcher = fetch, now = Date.now) {
  // Fetch fixed, allowlisted endpoints only; upstream content cannot supply a URL.
  if (!SOURCES.includes(source)) throw new Error('Unknown source');
  try {
    const tip = (await boundedText(fetcher, source.base + '/blocks/tip/hash', 128)).trim();
    if (!hash(tip)) throw failure('INVALID_RESPONSE');
    const observed_at_ms = now();
    let block;
    try { block = JSON.parse(await boundedText(fetcher, source.base + '/block/' + tip, 16384)); }
    catch (e) { throw failure(errors.has(e?.code) ? e.code : 'INVALID_RESPONSE'); }
    return { source: source.name, observed_at_ms, ok: true, block: normalizeBlock(block, tip) };
  } catch (e) {
    return { source: source.name, observed_at_ms: now(), ok: false,
      error: errors.has(e?.code) ? e.code : 'TIMEOUT_OR_NETWORK' };
  }
}
function sameBlock(a, b) {
  return a.hash === b.hash && a.height === b.height && a.previous_hash === b.previous_hash
    && a.block_timestamp_s === b.block_timestamp_s;
}
export function agreement(reports) {
  if (!reports[0].ok && !reports[1].ok) return 'UNAVAILABLE';
  if (!reports[0].ok || !reports[1].ok) return 'ONE_SOURCE_ONLY';
  return sameBlock(reports[0].block, reports[1].block) ? 'TWO_SOURCES_AGREE' : 'SOURCE_DISAGREEMENT';
}
export function transition(previous, current) {
  if (current.agreement !== 'TWO_SOURCES_AGREE') return 'UNCLASSIFIED';
  if (!previous || previous.agreement !== 'TWO_SOURCES_AGREE'
      || current.slot_ms - previous.slot_ms !== INTERVAL) return 'NO_COMPARABLE_PREVIOUS';
  const a = previous.reports[0].block, b = current.reports[0].block;
  if (sameBlock(a, b)) return 'SAME_REPORTED_TIP';
  if (b.height === a.height + 1 && b.previous_hash === a.hash) return 'REPORTED_DIRECT_EXTENSION';
  if (b.height <= a.height || b.height === a.height + 1) return 'POSSIBLE_REORGANIZATION';
  return 'GAP_OR_NONADJACENT_SAMPLE';
}
// Keep the provider-reported event timestamp distinct from our UTC bucket.
export function scheduledBucket(scheduledAt, now) {
  if (!epochMs(scheduledAt) || !epochMs(now) || scheduledAt > now) return null;
  const slot = Math.floor(scheduledAt / INTERVAL) * INTERVAL;
  return now - slot <= MAX_AGE ? slot : null;
}
export async function capture(slot, previous, fetcher = fetch, now = Date.now, scheduledAt = slot) {
  const started = now();
  if (!epochMs(slot) || scheduledBucket(scheduledAt, started) !== slot)
    throw new Error('INVALID_SCHEDULE');
  const reports = await Promise.all(SOURCES.map(s => readProvider(s, fetcher, now)));
  const record = { schema: 'ailee-live-observation-v1', scope: SCOPE, slot_ms: slot,
    trigger_scheduled_at_ms: scheduledAt, started_at_ms: started, completed_at_ms: now(), reports, agreement: agreement(reports),
    transition: 'UNCLASSIFIED' };
  record.transition = transition(previous, record);
  if (!validRecord(record)) throw new Error('INVALID_RECORD');
  return record;
}
export function validRecord(r) {
  if (!r || r.schema !== 'ailee-live-observation-v1' || r.scope !== SCOPE ||
      !epochMs(r.slot_ms) || r.slot_ms % INTERVAL !== 0 || !epochMs(r.started_at_ms)
      || scheduledBucket(r.trigger_scheduled_at_ms, r.started_at_ms) !== r.slot_ms
      || !epochMs(r.completed_at_ms) || r.completed_at_ms < r.started_at_ms
      || r.completed_at_ms - r.started_at_ms > 30_000 ||
      !Array.isArray(r.reports) || r.reports.length !== SOURCES.length ||
      !outcomes.has(r.transition)) return false;
  for (let i=0; i<SOURCES.length; i++) {
    const s = r.reports[i];
    if (!s || s.source !== SOURCES[i].name || typeof s.ok !== 'boolean' ||
        !epochMs(s.observed_at_ms) || s.observed_at_ms < r.started_at_ms
        || s.observed_at_ms > r.completed_at_ms) return false;
    if (s.ok) {
      const b = s.block;
      if (!b || !hash(b.hash) || !height(b.height) || !hash(b.previous_hash)
          || !timestamp(b.block_timestamp_s) || 'error' in s) return false;
    } else if (!errors.has(s.error) || 'block' in s) return false;
  }
  return r.agreement === agreement(r.reports)
    && (r.agreement === 'TWO_SOURCES_AGREE' ? r.transition !== 'UNCLASSIFIED' : r.transition === 'UNCLASSIFIED');
}
export function freshness(record, now = Date.now()) {
  if (!record) return 'UNAVAILABLE';
  if (!validRecord(record) || !epochMs(now) || record.completed_at_ms > now)
    return 'UNAVAILABLE';
  if (now - record.slot_ms > MAX_AGE || now - record.completed_at_ms > MAX_AGE) return 'STALE';
  return 'RECENT_SAMPLE'; // Freshness of the *sample*, not proof of chain truth.
}
