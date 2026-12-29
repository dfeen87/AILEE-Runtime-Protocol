let refreshing = false;
async function refreshDirectory() {
  if (refreshing) return;
  refreshing = true;
  const target = document.getElementById('directory-status');
  try {
    const [statusResponse, feedResponse] = await Promise.all([
      fetch('status.json', {cache: 'no-store'}), fetch('feed.json', {cache: 'no-store'})
    ]);
    if (!statusResponse.ok || !feedResponse.ok) throw new Error('unavailable');
    const status = await statusResponse.json();
    const bytes = await feedResponse.arrayBuffer();
    const digest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), b => b.toString(16).padStart(2,'0')).join('');
    if (status.version !== 'ailee-directory-status/1' || digest !== status.public_feed_sha256) throw new Error('inconsistent deployment');
    const now = Math.floor(Date.now()/1000);
    const active = JSON.parse(new TextDecoder().decode(bytes)).filter(r => r.body.listing.entry.opt_in === true && r.body.listing.entry.expires_at > now);
    const providers = active.filter(r => r.body.listing.kind === 'provider').length;
    const requests = active.filter(r => r.body.listing.kind === 'request').length;
    target.textContent = `${providers} active provider listing(s) • ${requests} active request listing(s) • directory rebuilt ${new Date(status.generated_at*1000).toISOString()}. Feed and status bytes agree; signatures and trust still require your verifier.`;
  } catch (_) {
    target.textContent = 'Directory status unavailable or inconsistent. Refresh or verify the feed independently before using it.';
  } finally {
    refreshing = false;
  }
}
refreshDirectory();
setInterval(refreshDirectory, 60000);
