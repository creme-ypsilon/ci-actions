// Sitemap expansion, restated byte for byte in form-protection and seo-aeo: each action is its own
// package, and each selftest.mjs holds its copy to the other's.

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const charOf = (n) => { try { return String.fromCodePoint(n); } catch { return ''; } };
// XML escapes `&` in a <loc> (`?a=1&amp;b=2`): read raw, that URL is another page. One pass, so
// `&amp;lt;` stays `&lt;`. A CDATA section is literal.
const decode = (s) => s.replace(/&(?:#x([0-9a-f]+)|#(\d+)|(amp|lt|gt|quot|apos));/gi, (_, hex, dec, name) => (name ? ENTITIES[name.toLowerCase()] : charOf(parseInt(hex || dec, hex ? 16 : 10))));
export const extractLocs = (xml) => [...String(xml).matchAll(/<loc>\s*(?:<!\[CDATA\[([\s\S]*?)\]\]>|([^<]*))\s*<\/loc>/gi)]
  .map((m) => (m[1] !== undefined ? m[1] : decode(m[2])).trim()).filter(Boolean);

// A refusal, a server error or a failed fetch says nothing about the sitemap: nobody read it.
const refused = (r) => !!r.error || [401, 403, 408, 425, 429].includes(r.status) || r.status >= 500;

// The pages behind a sitemap or an index of them: { urls, dead, unread, problems }. `dead` says why
// nothing came of it, and `unread` that it was never read, or none of its children was, rather than read
// and empty; `problems` names each child whose pages are missing from `urls`: [{ where, why }].
// `get(url, retry)` answers { error } or { status, body, redirectFault }.
export async function expandSitemap(sitemap, get, maxChildren = 5) {
  // A second look for what is often gone a moment later: a 5xx, a rate limit, a cold cache.
  const read = async (url) => {
    let why = '', unread = false;
    for (let attempt = 0; attempt < 2; attempt++) {
      if (attempt) await new Promise((r) => setTimeout(r, 1500));
      const r = await get(url, attempt > 0);
      if (!r.error && r.status >= 200 && r.status < 300) return { body: r.body, locs: extractLocs(r.body), index: /<sitemapindex\b/i.test(r.body) };
      why = r.error ? `fetch failed (${r.error})` : `HTTP ${r.status}${r.redirectFault ? `, ${r.redirectFault}` : ''}`;
      unread = refused(r);
    }
    return { why, unread };
  };
  const nothing = (doc) => (/<(?:urlset|sitemapindex)\b/i.test(doc.body) ? 'it lists no URL' : 'not a sitemap');
  const root = await read(sitemap);
  if (root.why) return { urls: [], dead: root.why, unread: root.unread, problems: [] };
  if (!root.index) return { urls: root.locs, dead: root.locs.length ? '' : nothing(root), unread: false, problems: [] };
  const urls = [], problems = [];
  let unread = root.locs.length > 0;
  for (const child of root.locs.slice(0, maxChildren)) {
    const c = await read(child);
    unread &&= !!c.unread;
    if (c.why) problems.push({ where: child, why: c.why });
    else if (c.index) problems.push({ where: child, why: 'an index inside an index, not followed' });
    else if (!c.locs.length && !/<urlset\b/i.test(c.body)) problems.push({ where: child, why: 'not a sitemap' });
    else for (const u of c.locs) urls.push(u);
  }
  for (const child of root.locs.slice(maxChildren)) problems.push({ where: child, why: `not read: past the first ${maxChildren} children of the index` });
  return { urls, dead: urls.length ? '' : root.locs.length ? 'none of its children lists a page' : nothing(root), unread, problems };
}
