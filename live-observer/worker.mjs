import { capture, validRecord, freshness, INTERVAL, MAX_AGE, RETENTION, HISTORY_LIMIT, SCOPE } from './observer.mjs';

const securityHeaders = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' wss://mempool.space; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'Permissions-Policy': 'camera=(), geolocation=(), microphone=()',
};
const response = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { ...securityHeaders, 'Content-Type':'application/json; charset=utf-8', 'Cache-Control':'no-store' },
});
function decode(row) {
  if (!row || typeof row.record !== 'string' || row.record.length > 8192) throw new Error('Invalid stored sample');
  const r = JSON.parse(row.record);
  if (!validRecord(r) || r.slot_ms !== row.slot_ms) throw new Error('Invalid stored sample');
  return r;
}
export async function collect(env, slot, fetcher = fetch, now = Date.now) {
  const t = now();
  if (!Number.isSafeInteger(slot) || slot < 0 || slot % INTERVAL || slot > t + 5000 || t - slot > MAX_AGE)
    return 'REJECTED_SCHEDULE';
  const latest = await env.DB.prepare('SELECT slot_ms, record FROM samples ORDER BY slot_ms DESC LIMIT 1').first();
  if (latest && latest.slot_ms >= slot) return 'DUPLICATE_OR_SUPERSEDED';
  const previous = latest ? decode(latest) : null;
  const record = await capture(slot, previous, fetcher, now);
  // Atomic D1 batch: deduplicate concurrent invocations and cap retention.
  // No assumptions about a missing invocation: gaps remain missing.
  const results = await env.DB.batch([
    env.DB.prepare('INSERT OR IGNORE INTO samples(slot_ms, record) SELECT ?, ? WHERE (SELECT MAX(slot_ms) FROM samples) IS ?').bind(slot, JSON.stringify(record), previous?.slot_ms ?? null),
    env.DB.prepare('DELETE FROM samples WHERE slot_ms < ?').bind(slot - RETENTION),
  ]);
  if (results.some(item => item.success !== true)) throw new Error('Sample storage failed');
  return results[0].meta?.changes === 1 ? 'STORED' : 'DUPLICATE_OR_SUPERSEDED';
}
export async function state(env, now = Date.now()) {
  const result = await env.DB.prepare('SELECT slot_ms, record FROM samples ORDER BY slot_ms DESC LIMIT ?').bind(HISTORY_LIMIT).all();
  if (result.success !== true || !Array.isArray(result.results) || result.results.length > HISTORY_LIMIT)
    throw new Error('Sample storage unavailable');
  const history = result.results.map(decode);
  for (let i=1;i<history.length;i++) if (history[i-1].slot_ms <= history[i].slot_ms)
    throw new Error('Invalid sample order');
  const latest = history[0] ?? null;
  if (freshness(latest, now) === 'UNAVAILABLE' && latest) throw new Error('Invalid sample time');
  return { schema:'ailee-live-state-v1', scope:SCOPE, freshness:freshness(latest,now),
    sample_interval_seconds: INTERVAL/1000, history, server_time_ms:now,
    authority:false, settlement:false, node_validated:false, verified_execution:false };
}
export default {
  async scheduled(controller, env) {
    if (controller.cron !== '*/5 * * * *') throw new Error('Unexpected scheduled trigger');
    const outcome = await collect(env, controller.scheduledTime);
    console.log('live_observer_sample', outcome);
  },
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== 'GET') return response({error:'METHOD_NOT_ALLOWED'},405);
    if (url.search) return response({error:'QUERY_NOT_SUPPORTED'},400);
    if (url.pathname === '/api/state') {
      try { return response(await state(env)); }
      catch { return response({schema:'ailee-live-state-v1',scope:SCOPE,freshness:'UNAVAILABLE',error:'SAMPLE_STORAGE_UNAVAILABLE'},503); }
    }
    if (!['/','/index.html','/app.mjs','/view-model.mjs','/styles.css'].includes(url.pathname))
      return response({error:'NOT_FOUND'},404);
    const asset = await env.ASSETS.fetch(request);
    const headers = new Headers(asset.headers);
    for (const [k,v] of Object.entries(securityHeaders)) headers.set(k,v);
    headers.set('Cache-Control','no-store');
    return new Response(asset.body,{status:asset.status,headers});
  },
};
