// verify-homepage — which requests carry the caller's verify token, and how it is attached.
//
// Chromium replays a custom request header on every redirect hop, and Playwright's `route.continue({ headers })`
// decides once per request, never per hop: a first-party URL, image or iframe that redirected off-host handed
// the token to the third party. The DevTools `Fetch` domain pauses EVERY hop, and its header
// overrides do not extend to the next one, so each hop is judged by its own URL.

// The caller's hosts and their www/apex variants. The token goes to them over https, and over http only where
// the caller's own URL for that host is http: a cleartext hop of an https site never carries it.
export function requestScope(urls) {
  const cleartext = new Map(); // host → may the token go over http:
  const origins = new Set();
  for (const u of urls) {
    let p;
    try { p = new URL(u); } catch { continue; }
    if (!/^https?:$/.test(p.protocol)) continue;
    const apex = p.host.replace(/^www\./, '');
    for (const host of new Set([p.host, apex, `www.${apex}`])) {
      let origin;
      try { origin = new URL(`${p.protocol}//${host}`).origin; } catch { continue; } // www.127.0.0.1 is no host
      cleartext.set(host, cleartext.get(host) || p.protocol === 'http:');
      origins.add(origin);
    }
  }
  return {
    origins: [...origins],
    allows(url) {
      let p;
      try { p = new URL(url); } catch { return false; }
      return cleartext.has(p.host) && (p.protocol === 'https:' || (p.protocol === 'http:' && cleartext.get(p.host)));
    },
  };
}

// Await it before the page's first navigation. One page, one session: a popup, a worker or an out-of-process
// iframe has none, so it sends no token. Playwright's own interception (`route`) must not run beside it.
export async function attachToken(ctx, page, { token, scope, onRefused = () => {} }) {
  const cdp = await ctx.newCDPSession(page);
  cdp.on('Fetch.requestPaused', async ({ requestId, request }) => {
    try {
      if (scope.allows(request.url)) {
        const kept = Object.entries(request.headers).filter(([name]) => name.toLowerCase() !== 'x-verify-source');
        const headers = [...kept, ['X-Verify-Source', token]].map(([name, value]) => ({ name, value: String(value) }));
        await cdp.send('Fetch.continueRequest', { requestId, headers });
        return;
      }
    } catch {
      // A header Chromium refuses must cost the token, never hang the page: fall through to a plain continue.
      if (await cdp.send('Fetch.continueRequest', { requestId }).then(() => true, () => false)) onRefused();
      return;
    }
    await cdp.send('Fetch.continueRequest', { requestId }).catch(() => {}); // the page closed mid-request
  });
  await cdp.send('Fetch.enable');
}
