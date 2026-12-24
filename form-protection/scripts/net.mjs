// Fetching and input parsing, restated byte for byte in contract-check, form-protection and seo-aeo:
// each action is its own package, and each selftest.mjs holds its copy to the others'.

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- inputs ----------

// A value that is not true/false (or not a count) takes the default and lands in `bad`, so the report
// names it: `fail-on-critical: yes` read as report-only, and said nothing.
export function readFlag(name, raw, fallback, bad) {
  const v = String(raw ?? '').trim().toLowerCase();
  if (v === 'true' || v === 'false') return v === 'true';
  if (v) bad.push({ name, raw: v, want: 'true or false', used: String(fallback) });
  return fallback;
}
export function readCount(name, raw, fallback, min, bad) {
  const v = String(raw ?? '').trim();
  if (/^\d+$/.test(v) && Number(v) >= min) return Number(v);
  if (v) bad.push({ name, raw: v, want: `a whole number, ${min} or more`, used: String(fallback) });
  return fallback;
}
// The `urls` input, split on whitespace. To YAML a `# note` inside a `urls: |` block is text, so each of
// its words was read as a page and used up max-urls: it is dropped, to the end of its line.
export const readUrls = (raw) => String(raw ?? '').replace(/(^|\s)#.*/gm, '$1').split(/\s+/).filter(Boolean);
// A value no header can carry (a line break pasted into the secret) fails every request, in an error
// that quotes it. It is named here without its value, and not sent.
export function readToken(name, raw, bad) {
  const v = String(raw ?? '').trim();
  if (/^[\t\x20-\x7e\x80-\xff]*$/.test(v)) return v;
  bad.push({ name, raw: '(not shown)', want: 'one line a header can carry', used: 'no token' });
  return '';
}

// ---------- the verify token's scope ----------

// The token goes to the caller's own hosts and their www/apex twins, and over cleartext http only where
// the caller's own URL for that host is http: a redirect or a probe down to port 80 must not leak it.
export function tokenScope() {
  const declared = new Map();   // host -> the caller wired it as http://
  return {
    add(url) {
      try { const u = new URL(url); declared.set(u.host, declared.get(u.host) || u.protocol === 'http:'); } catch { /* not a URL */ }
    },
    allows(url) {
      let u; try { u = new URL(url); } catch { return false; }
      const apex = u.host.replace(/^www\./, '');
      const wired = [u.host, apex, `www.${apex}`].find((h) => declared.has(h));
      return wired !== undefined && (u.protocol === 'https:' || (u.protocol === 'http:' && declared.get(wired)));
    },
  };
}

// ---------- fetching ----------

// 50 MiB, the sitemap protocol's own limit: an endless body would otherwise fill the runner's memory
// until the timeout, and a run that dies takes its report with it.
export const BODY_CAP = 50 * 1024 * 1024;
export async function readBody(r, cap = BODY_CAP, { truncate = false } = {}) {
  const chunks = [];
  let size = 0;
  if (r.body) for await (const c of r.body) {
    if (size + c.length > cap) {
      if (!truncate) throw Object.assign(new Error(`body over ${cap} bytes`), { final: true });
      chunks.push(c.subarray(0, cap - size));
      break;
    }
    chunks.push(c);
    size += c.length;
  }
  return Buffer.concat(chunks);
}

// Where a redirect points. A header's bytes reach JS one character each; a site that writes its Greek
// path unescaped meant UTF-8, and browsers follow it as that.
export function locationOf(headers) {
  const v = headers.get('location');
  return v && /[^\0-\x7f]/.test(v) ? Buffer.from(v, 'latin1').toString('utf8') : v;
}

// The cookies one redirect chain sets, sent back to the host that set them, as a browser would: a bot
// challenge that redirects to its own URL until its cookie returns is otherwise a loop no visitor sees.
function cookieJar() {
  const hosts = new Map();
  return {
    // Keeps what a response sets, and says how many it set.
    take(host, headers) {
      const jar = hosts.get(host) || new Map();
      const set = headers.getSetCookie();
      for (const c of set) {
        const pair = c.split(';', 1)[0].trim(), name = pair.split('=', 1)[0];
        const gone = /;\s*max-age\s*=\s*(?:0+\s*(?:;|$)|-)/i.test(c) || Date.parse((/;\s*expires\s*=([^;]*)/i.exec(c) || [])[1]) < Date.now();
        if (gone || !name || !pair.includes('=')) jar.delete(name); else jar.set(name, pair);
      }
      hosts.set(host, jar);
      return set.length;
    },
    of: (host) => [...(hosts.get(host) || new Map()).values()].join('; '),
  };
}

// Redirects are followed MANUALLY so headersFor(url) is asked again at every hop. A chain that never
// lands is the site's answer, not a network fault: it returns its last 3xx status and a `redirectFault`.
// A URL seen twice is not cut short: a site may answer 200 on the second visit. One that still sets a
// new cookie at its last hop is a challenge this client did not pass, so it throws: nobody looked.
export async function followFetch(url, headersFor, maxHops = 6) {
  let current = url, redirected = false, looped = false, status = 0, fresh = 0;
  const seen = new Set(), jar = cookieJar();
  const never = (redirectFault) => ({ status, finalUrl: current, redirected: true, headers: {}, body: '', bytes: Buffer.alloc(0), redirectFault });
  for (let i = 0; i < maxHops; i++) {
    const { host } = new URL(current);
    const headers = headersFor(current);
    const cookie = [headers.cookie, jar.of(host)].filter(Boolean).join('; ');
    const r = await fetch(current, { headers: cookie ? { ...headers, cookie } : headers, redirect: 'manual', signal: AbortSignal.timeout(25000) });
    status = r.status;
    const loc = locationOf(r.headers);
    if (status >= 300 && status < 400 && loc) {
      await r.body?.cancel();
      let next = null; try { next = new URL(loc, current); } catch { /* no URL */ }
      if (!next || !/^https?:$/.test(next.protocol)) return never('a redirect to no http(s) URL');
      fresh = jar.take(host, r.headers);
      seen.add(new URL(current).href);
      looped = looped || seen.has(next.href);
      current = next.href; redirected = true;
      continue;
    }
    const bytes = await readBody(r);
    // TextDecoder is what r.text() uses: UTF-8, a leading BOM dropped.
    return { status, finalUrl: current, redirected, headers: Object.fromEntries(r.headers), body: new TextDecoder().decode(bytes), bytes };
  }
  if (looped && fresh) throw Object.assign(new Error('a redirect loop that sets a new cookie at every turn, as a bot challenge does'), { final: true });
  return never(looped ? 'a redirect loop' : `more than ${maxHops - 1} redirects`);
}

// Retry once on a NETWORK/timeout error (transient) — never on a real HTTP status.
export async function retryOnce(get) {
  try { return await get(); } catch (e1) {
    if (e1.final) return { error: e1.message };
    await sleep(1500);
    try { return await get(); } catch (e2) { return { error: e2.message || String(e2) }; }
  }
}
