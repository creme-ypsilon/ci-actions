// verify-homepage — when has a loaded page gone quiet, so that late layout is in place before it is measured?
//
// Playwright's `networkidle` never comes on a page where a worker started from a blob: URL is stopped before it
// loaded, or never returns: that request is announced and its end never is. Cloudflare Turnstile does this on
// every page that carries it, so each page open waited out the whole timeout. A blob: URL is no network: the
// count kept here leaves it out, and whichever of the two signals comes first ends the wait. A worker script
// from an http URL has the same fault and still costs the timeout: it looks like a download still under way.

const QUIET_MS = 500; // as long as `networkidle` asks for
const nets = new WeakMap();

// Before the page's first navigation: a request already under way is not seen.
export function watchNetwork(page) {
  const net = { open: new Set(), last: Date.now() };
  nets.set(page, net);
  page.on('request', (r) => {
    if (r.url().startsWith('blob:')) return;
    net.open.add(r);
    net.last = Date.now();
  });
  for (const end of ['requestfinished', 'requestfailed']) {
    page.on(end, (r) => { if (net.open.delete(r)) net.last = Date.now(); });
  }
}

// → true once the page is quiet, false when it was not within `timeout` ms.
export async function waitQuiet(page, timeout) {
  const net = nets.get(page);
  const until = Date.now() + timeout;
  let idle;
  page.waitForLoadState('networkidle', { timeout }).then(() => { idle = true; }, () => { idle = false; });
  while (idle === undefined && Date.now() < until) {
    if (!net.open.size && Date.now() - net.last >= QUIET_MS) return true;
    await new Promise((r) => setTimeout(r, 50));
  }
  return idle === true;
}
