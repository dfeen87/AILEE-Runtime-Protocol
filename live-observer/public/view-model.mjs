const HASH = /^[0-9a-f]{64}$/;
const scopes = 'THIRD_PARTY_REPORTED_MAINNET_OBSERVATION_ONLY';
const height = n => Number.isSafeInteger(n) && n >= 0 && n <= 100_000_000;
export function decodeStream(text) {
  if (typeof text !== 'string' || text.length > 512_000) return null;
  let m;
  try { m = JSON.parse(text); } catch { return null; }
  if (!m || typeof m !== 'object') return null;
  const entries = m.block ? [m.block] : Array.isArray(m.blocks) && m.blocks.length <= 50 ? m.blocks : [];
  const valid = entries.filter(b => b && typeof b.id === 'string' && HASH.test(b.id) && height(b.height));
  if (!valid.length || valid.length !== entries.length) return null;
  valid.sort((a,b) => b.height - a.height);
  const top = valid[0];
  if (valid.some(b => b.height === top.height && b.id !== top.id)) return null;
  return {hash:top.id,height:top.height};
}
export function decodeState(data) {
  if (!data || data.schema !== 'ailee-live-state-v1' || data.scope !== scopes
      || data.authority !== false || data.settlement !== false || data.node_validated !== false
      || data.verified_execution !== false || !['RECENT_SAMPLE','STALE','UNAVAILABLE'].includes(data.freshness)
      || !Number.isSafeInteger(data.server_time_ms) || !Array.isArray(data.history)
      || data.history.length > 12) throw new Error('Invalid observation response');
  const names = ['mempool.space','blockstream.info'];
  for (const r of data.history) {
    if (!r || r.schema !== 'ailee-live-observation-v1' || r.scope !== scopes
      || !Number.isSafeInteger(r.slot_ms) || r.slot_ms < 0 || r.slot_ms % 300000
      || !Number.isSafeInteger(r.trigger_scheduled_at_ms) || r.trigger_scheduled_at_ms < r.slot_ms || r.trigger_scheduled_at_ms >= r.slot_ms + 300000
      || !Number.isSafeInteger(r.started_at_ms) || r.started_at_ms < r.trigger_scheduled_at_ms || r.started_at_ms - r.slot_ms > 900000
      || !Number.isSafeInteger(r.completed_at_ms) || r.completed_at_ms < r.started_at_ms || r.completed_at_ms - r.started_at_ms > 30000
      || !Array.isArray(r.reports) || r.reports.length !== 2 ||
      !['TWO_SOURCES_AGREE','SOURCE_DISAGREEMENT','ONE_SOURCE_ONLY','UNAVAILABLE'].includes(r.agreement)
      || !['NO_COMPARABLE_PREVIOUS','SAME_REPORTED_TIP','REPORTED_DIRECT_EXTENSION','GAP_OR_NONADJACENT_SAMPLE','POSSIBLE_REORGANIZATION','UNCLASSIFIED'].includes(r.transition)) throw new Error('Invalid stored observation');
    r.reports.forEach((s,i)=>{
      if (!s || s.source !== names[i] || typeof s.ok !== 'boolean' || !Number.isSafeInteger(s.observed_at_ms)
          || s.observed_at_ms < r.started_at_ms || s.observed_at_ms > r.completed_at_ms || (s.ok && (!s.block || typeof s.block.hash !== 'string' || !HASH.test(s.block.hash) || !height(s.block.height) || !HASH.test(s.block.previous_hash) || !Number.isSafeInteger(s.block.block_timestamp_s) || 'error' in s))
          || (!s.ok && (!['HTTP_ERROR','INVALID_RESPONSE','TIMEOUT_OR_NETWORK'].includes(s.error) || 'block' in s)))
        throw new Error('Invalid source report');
    });
    const [a,b] = r.reports;
    const expected = !a.ok && !b.ok ? 'UNAVAILABLE' : !a.ok || !b.ok ? 'ONE_SOURCE_ONLY' :
      ['hash','height','previous_hash','block_timestamp_s'].every(k=>a.block[k]===b.block[k]) ? 'TWO_SOURCES_AGREE':'SOURCE_DISAGREEMENT';
    if (r.agreement!==expected || (expected!=='TWO_SOURCES_AGREE')!==(r.transition==='UNCLASSIFIED')) throw new Error('False agreement');
  }
  for(let i=1;i<data.history.length;i++)if(data.history[i-1].slot_ms<=data.history[i].slot_ms)throw new Error('Invalid history order');
  if (data.history.length === 0 && data.freshness !== 'UNAVAILABLE') throw new Error('No sample');
  if (data.history[0] && (data.history[0].slot_ms > data.server_time_ms || data.history[0].completed_at_ms > data.server_time_ms)) throw new Error('Future sample');
  if (data.history[0] && data.freshness === 'RECENT_SAMPLE' && data.server_time_ms - data.history[0].slot_ms > 900000) throw new Error('Stale sample labeled recent');
  return data;
}
