// security-baseline targets — file lists as each scanner takes them. PURE: no I/O, no process exit.
// selftest-scope.mjs pins every function here and that scan.mjs uses it.

// One test for a Dockerfile, for the diff, the whole tree and the install step alike.
export const isDockerfile = (f) => /(^|\/)Dockerfile(\.|$)|\.dockerfile$/i.test(f);

// A tracked name may start with a dash, and a scanner reads that as a flag: handed `--exclude=x.php`,
// semgrep 1.178.0 left that file out of the scan without a word. `./` makes it a path again.
export const asArg = (f) => (f.startsWith('-') ? `./${f}` : f);

// A command line holds about 2 MB on Linux and 1 MB on macOS, environment included; past that the
// scanner never starts (E2BIG). Files are handed over in batches well under it.
export const ARGV_BYTES = 512 * 1024;
export function batches(files, max = ARGV_BYTES) {
  const out = [];
  let size = 0;
  for (const f of files) {
    const n = Buffer.byteLength(f) + 1;
    if (!out.length || size + n > max) { out.push([]); size = 0; }
    out[out.length - 1].push(f);
    size += n;
  }
  return out;
}

// semgrep takes a file's language from its extension, and skips one it does not know even when the file
// is named on its command line (measured on 1.178.0: .astro, .mts and .cts never reach paths.scanned, so
// the Astro rules graded no .astro file until v1.34.0). Such a file is scanned as a .ts copy instead.
export const needsStaging = (f) => /\.(astro|mts|cts)$/i.test(f);
// A comment first: one that says `<script>` opens no script, and is skipped whole.
const SCRIPT = /<!--[\s\S]*?-->|\{\/\*[\s\S]*?\*\/\}|<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
const NOT_JS = /\btype\s*=\s*["']?(?!module\b|(?:text|application)\/(?:java|type|ecma)script\b)[^"'\s>]/i;
export function asTypeScript(file, src) {
  if (!/\.astro$/i.test(file)) return src;
  // The code of a page (its frontmatter and its <script> bodies) on the lines it is written on, every
  // other line blank: a finding's line needs no translation. The template's own expressions are not
  // TypeScript, and stay ungraded (README §Honest limits).
  const lines = src.split('\n');
  const keep = lines.map(() => '');
  let body = 0;   // the offset the template starts at
  const open = lines.findIndex((l) => l.trim() !== '');
  if (open >= 0 && /^\s*---/.test(lines[open])) {
    // A `---` inside a template literal (an odd count of backticks before it) closes nothing. With none
    // left outside one, a stray backtick was counted: the first fence closes it after all.
    const ticks = (l) => (l.match(/(?<!\\)`/g) || []).length;
    let close = -1, first = -1, odd = ticks(lines[open]) % 2;
    for (let i = open + 1; i < lines.length && close < 0; i++) {
      if (/^\s*---/.test(lines[i])) { if (first < 0) first = i; if (!odd) close = i; }
      odd = (odd + ticks(lines[i])) % 2;
    }
    if (close < 0) close = first < 0 ? lines.length : first;
    keep[open] = lines[open].replace(/^\s*---/, '');
    for (let i = open + 1; i < close; i++) keep[i] = lines[i];
    body = lines.slice(0, close + 1).join('\n').length;
  }
  for (const m of src.slice(body).matchAll(SCRIPT)) {
    if (m[1] === undefined || NOT_JS.test(m[1])) continue;
    const at = body + m.index + m[0].indexOf('>', '<script'.length + m[1].length) + 1;
    const first = src.slice(0, at).split('\n').length - 1;
    // Two scripts on one line: a lone \r ends a `//` comment of the first and is no new line to semgrep.
    m[2].split('\n').forEach((l, i) => { keep[first + i] += `${keep[first + i] && l ? '\r;' : ''}${l}`; });
  }
  return keep.join('\n');
}

// Changed files that hold code no rule pack here reads, counted by extension, for the report: a PASS
// says nothing about them. Prose, styles and assets are not listed.
const UNREAD = new Set(['.vue', '.svelte', '.inc', '.module', '.install', '.cs', '.kt', '.kts', '.swift', '.scala', '.rs', '.c', '.cc', '.cpp', '.h', '.hpp', '.m', '.dart', '.lua', '.pl', '.pm', '.ex', '.exs', '.groovy', '.ps1', '.tf', '.sol']);
export function unreadTypes(files) {
  const n = new Map();
  for (const f of files || []) {
    const ext = (/\.[^./]+$/.exec(f) || [''])[0].toLowerCase();
    if (UNREAD.has(ext)) n.set(ext, (n.get(ext) || 0) + 1);
  }
  return [...n].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([e, k]) => `${e} ${k}`).join(', ');
}

// The added lines of a `git log -p -U0 --format='commit %H'` that carry trufflehog's own waiver.
export const IGNORE_TAG = 'trufflehog:ignore';
export function ignoreTagLines(patch) {
  const out = [];
  let commit = '', file = '', line = 0, left = 0;
  for (const l of String(patch || '').split('\n')) {
    // Inside a hunk a line is content whatever it looks like: `+++ x` there is an added `++ x`.
    if (left > 0 && l[0] === '+') { if (l.includes(IGNORE_TAG)) out.push({ file, line, commit }); line++; left--; continue; }
    if (left > 0 && l[0] === '-') continue;
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(l);
    if (hunk) { line = +hunk[1]; left = hunk[2] === undefined ? 1 : +hunk[2]; continue; }
    if (l.startsWith('commit ')) commit = l.slice(7).trim();
    else if (l.startsWith('+++ ')) file = l.slice(4).replace(/^b\//, '').replace(/\t$/, '');
  }
  return out;
}
