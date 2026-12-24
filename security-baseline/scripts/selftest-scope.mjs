// Offline self-test for what each scanner is handed: which files, under which flags, and how a finding
// finds its way back to the file it is about. selftest.mjs grades what the scanners ANSWER; every defect
// pinned here was one where a scanner was never asked. Same shape: the pure modules first, then the real
// scan.mjs over throwaway repositories, with stub scanners that log their argv. No network, no scanner.
// Run: node scripts/selftest-scope.mjs
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { isDockerfile, asArg, batches, asTypeScript, needsStaging, unreadTypes, ignoreTagLines } from './targets.mjs';
import { readInputs } from './inputs.mjs';
import { parsePromote, RESERVED_CHECKS } from './tiers.mjs';

let failed = 0;
const check = (name, cond, detail = '') => { if (cond) console.log(`  ✅ ${name}`); else { console.log(`  ❌ ${name} ${detail}`); failed++; } };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const here = (rel) => fileURLToPath(new URL(rel, import.meta.url));

console.log('\n# targets — file lists as each scanner takes them (pure)');
check('one Dockerfile test for both scopes', ['Dockerfile', 'a/Dockerfile', 'Dockerfile.prod', 'x/dockerfile', 'svc.dockerfile', 'svc.Dockerfile'].every(isDockerfile)
  && !['Dockerfiles.md', 'docs/Dockerfile-notes', 'a/NotDockerfile', 'dockerfile/readme'].some(isDockerfile));
check('a name that starts with a dash becomes a path, any other stays as it is', same(['--exclude=*.php', '-x', 'a/-b.php', 'σ.php'].map(asArg), ['./--exclude=*.php', './-x', 'a/-b.php', 'σ.php']));
{
  const files = Array.from({ length: 50 }, (_, i) => `d/${'σ'.repeat(10)}${String(i).padStart(3, '0')}.php`);
  const size = (l) => l.reduce((n, f) => n + Buffer.byteLength(f) + 1, 0);
  const cap = size(files.slice(0, 7));
  const out = batches(files, cap);
  check('batches: every file once, in order, no batch over the cap, sizes counted in bytes', same(out.flat(), files) && out.every((b) => size(b) <= cap) && out[0].length === 7, JSON.stringify(out.map((b) => b.length)));
  check('batches: exactly at the cap is one batch, one byte under it is two', batches(files, size(files)).length === 1 && batches(files, size(files) - 1).length === 2);
  check('batches: a name longer than the cap still goes, alone; no file is no batch', same(batches(['a', 'b'.repeat(99), 'c'], 10), [['a'], ['b'.repeat(99)], ['c']]) && batches([]).length === 0);
}
check('semgrep knows .ts and not .astro, .mts or .cts: those are staged', ['a.astro', 'b.mts', 'c.CTS'].every(needsStaging) && !['a.ts', 'b.tsx', 'c.php', 'd.mjs', 'e.d.ts'].some(needsStaging));
{
  const page = ['---', "const q = Astro.url.searchParams.get('q');", 'eval(q);', '---', '<h1>{q}</h1>', '<script type="application/ld+json">{"a": 1}</script>',
    '<script>', '  eval(location.hash);', '</script>', '<script is:inline>eval(a)</script><script type="module">eval(b)</script>', '<p>eval(c)</p>'].join('\n');
  const ts = asTypeScript('p.astro', page).split('\n');
  check('.astro: frontmatter and script bodies on their own lines, everything else blank', ts.length === 11
    && ts[1] === "const q = Astro.url.searchParams.get('q');" && ts[2] === 'eval(q);' && ts[7].trim() === 'eval(location.hash);'
    && ts[9].includes('eval(a)') && ts[9].includes('eval(b)') && [0, 3, 4, 5, 6, 8, 10].every((i) => ts[i].trim() === ''), JSON.stringify(ts));
  check('.astro with no frontmatter and no script: nothing to grade', asTypeScript('p.astro', '<h1>eval(x)</h1>\n--- not a fence\n').trim() === '');
  const commented = asTypeScript('p.astro', ['<!-- only <script> or', '<template> may --><script>eval(a)</script>', '{/* <script> */}', '<script>const s = "<!--";', 'eval(b);</script>'].join('\n')).split('\n').map((l) => l.trim());
  check('.astro: a <script> named in a comment is not one, a comment mark inside a script is code', same(commented, ['', 'eval(a)', '', 'const s = "<!--";', 'eval(b);']), JSON.stringify(commented));
  check('.astro: code beside the opening fence is kept, CRLF too', asTypeScript('p.astro', '--- eval(a)\r\neval(b)\r\n---\r\n<p/>').split('\n').slice(0, 2).map((l) => l.trim()).join() === 'eval(a),eval(b)');
  const shared = asTypeScript('p.astro', '<script>a() // note</script><script>eval(b)</script>\n<script>eval(c)</script>\n').split('\n');
  check('.astro: a // comment that ends one script does not hide the next one on its line, nor move a line', shared[0] === 'a() // note\r;eval(b)' && shared[1] === 'eval(c)', JSON.stringify(shared));
  const fenced = asTypeScript('p.astro', ['---', 'const md = `', '---', 'title: x', '---', '`;', 'eval(q);', '---', '<p>eval(r)</p>'].join('\n')).split('\n');
  check('.astro: a --- inside a template literal does not close the frontmatter', fenced[6] === 'eval(q);' && fenced[7] === '' && fenced[8] === '', JSON.stringify(fenced));
  const stray = asTypeScript('p.astro', ['---', '// a stray ` here', 'eval(q);', '---', '<p>eval(r)</p>'].join('\n')).split('\n');
  check('.astro: with a stray backtick the first fence still closes it', stray[2] === 'eval(q);' && stray[4] === '', JSON.stringify(stray));
  check('.mts and .cts go through unchanged', asTypeScript('m.mts', 'eval(x)\n') === 'eval(x)\n' && asTypeScript('m.cts', 'a\n') === 'a\n');
}
check('changed files of a type no pack reads are counted by extension, prose and assets are not', unreadTypes(['a.vue', 'b/c.VUE', 'd.inc', 'e.php', 'f.md', 'g.astro', 'h.png']) === '.vue 2, .inc 1' && unreadTypes(['a.php', 'README.md']) === '');
{
  const patch = ['commit 1111111111111111111111111111111111111111', 'diff --git a/a.env b/a.env', '--- a/a.env', '+++ b/a.env', '@@ -3 +3,2 @@ x', '-old # trufflehog:ignore', '+K=1 # trufflehog:ignore', '+L=2',
    'diff --git a/σ.php b/σ.php', '--- /dev/null', '+++ b/σ.php', '@@ -0,0 +1,2 @@', '+<?php', '+$k = 1; // trufflehog:ignore',
    'commit 2222222222222222222222222222222222222222', 'diff --git a/a.env b/a.env', '--- a/a.env', '+++ b/a.env', '@@ -9,0 +10 @@', '+++ trufflehog:ignore'].join('\n');
  check('trufflehog:ignore: added lines only, each with its file, line and commit', same(ignoreTagLines(patch), [
    { file: 'a.env', line: 3, commit: '1'.repeat(40) }, { file: 'σ.php', line: 2, commit: '1'.repeat(40) }, { file: 'a.env', line: 10, commit: '2'.repeat(40) },
  ]), JSON.stringify(ignoreTagLines(patch)));
}

console.log('\n# inputs — one reading of the action\'s strings (pure)');
{
  const d = readInputs({});
  check('nothing set: the documented defaults, nothing odd', d.failOnCritical && !d.reportMode && d.enableSca && d.enableHistory && d.verifiedSecrets && d.scope === 'diff'
    && same(d.severities, ['ERROR']) && same(d.semgrepConfigs, ['p/security-audit']) && d.odd.length === 0, JSON.stringify(d));
  const u = readInputs({ FAIL_ON_CRITICAL: 'False', REPORT_MODE: 'TRUE', ENABLE_SCA: 'False', ENABLE_SECRETS_HISTORY: ' false ', VERIFIED_SECRETS: 'Off', SCAN_SCOPE: 'FULL' });
  check('true and false in any case', !u.failOnCritical && u.reportMode && !u.enableSca && !u.enableHistory && !u.verifiedSecrets && u.scope === 'full' && u.odd.length === 0, JSON.stringify(u));
  const o = readInputs({ FAIL_ON_CRITICAL: 'nope', REPORT_MODE: 'yes please', SCAN_SCOPE: 'dif', VERIFIED_SECRETS: 'maybe' });
  check('a value nobody can read: the default, named (fail-on-critical still blocks, report-mode stays off)', o.failOnCritical && !o.reportMode && o.scope === 'full' && o.verifiedSecrets
    && o.odd.length === 4 && ['fail-on-critical', 'report-mode', 'scan-scope', 'verified-secrets'].every((n) => o.odd.some((l) => l.startsWith(`${n}: `))), JSON.stringify(o.odd));
  check('verified-secrets: false is off — an egress opt-out is never read as on', readInputs({ VERIFIED_SECRETS: 'false' }).verifiedSecrets === false);
  check('semgrep-severity is a MINIMUM: WARNING keeps ERROR, INFO keeps both', same(readInputs({ SAST_SEVERITY: 'warning' }).severities, ['ERROR', 'WARNING']) && same(readInputs({ SAST_SEVERITY: 'INFO' }).severities, ['ERROR', 'WARNING', 'INFO']));
  check('semgrep-severity: a value semgrep must judge goes to it as written', same(readInputs({ SAST_SEVERITY: 'HIGH' }).severities, ['HIGH']));
  check('semgrep-config takes several rulesets, comma, space or line separated', same(readInputs({ SEMGREP_CONFIG: 'p/security-audit, p/php\n./x.yaml' }).semgrepConfigs, ['p/security-audit', 'p/php', './x.yaml']));
  check('semgrep-config: an existing path stays one ruleset, spaces included', same(readInputs({ SEMGREP_CONFIG: 'my rules/a b.yaml' }, { exists: (p) => p === 'my rules/a b.yaml' }).semgrepConfigs, ['my rules/a b.yaml']));
}
check('critical-checks: an id nothing emits is ignored, never listed as promoted', RESERVED_CHECKS.size > 0
  && same(parsePromote([...RESERVED_CHECKS, 'argv-secret'].join(',')), { promote: ['argv-secret'], ignored: [...RESERVED_CHECKS] }), JSON.stringify(parsePromote([...RESERVED_CHECKS].join(','))));

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-scope-'));
try {
  const bin = path.join(tmp, 'bin'); fs.mkdirSync(bin);
  const base = { PATH: process.env.PATH, HOME: tmp, TMPDIR: tmp, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' };
  // A stub logs its argv, one JSON-ish line per argument between markers, then answers.
  const stub = (name, answer) => {
    const p = path.join(bin, name), log = path.join(tmp, `${name}.log`);
    fs.writeFileSync(p, `#!/bin/sh\n[ "$1" = "--version" ] && { echo 0.0.0-stub; exit 0; }\n{ echo '>>'; for a in "$@"; do printf '%s\\n' "$a"; done; } >> '${log}'\n${answer}\n`);
    fs.chmodSync(p, 0o755);
    return p;
  };
  const runsOf = (name) => { try { return fs.readFileSync(path.join(tmp, `${name}.log`), 'utf8').split('>>\n').filter(Boolean).map((r) => r.replace(/\n$/, '').split('\n')); } catch { return []; } };
  const report = 'out=""\nwhile [ $# -gt 0 ]; do [ "$1" = "--report-path" ] && { shift; out="$1"; }; shift; done\nprintf "[]\\n" > "$out"';
  // semgrep answers with one finding on line 2 of every staged copy it is handed, copy kept for reading.
  const kept = path.join(tmp, 'staged-copy');
  const hit = (id, line = 2) => `{\\"check_id\\":\\"${id}\\",\\"path\\":\\"$a\\",\\"start\\":{\\"line\\":${line}},\\"extra\\":{\\"message\\":\\"stub\\",\\"metadata\\":{\\"checkId\\":\\"ts-eval\\"}}}`;
  const stubs = {
    SEMGREP_BIN: stub('semgrep', `res=""\ncase "$*" in *wp-php.yaml*) for a in "$@"; do case "$a" in *.astro.ts) cp "$a" '${kept}'; res="${hit('rules.ts-dynamic-code-exec')},${hit('rules.ts-its-sibling')}" ;; esac; done ;; esac\nprintf '{"results":[%s],"errors":[]}\\n' "$res"`),
    GITLEAKS_BIN: stub('gitleaks', report), TRUFFLEHOG_BIN: stub('trufflehog', ':'),
    OSV_BIN: stub('osv', `echo '${JSON.stringify({ results: [{ source: { path: 'package-lock.json' }, packages: [{ package: { name: 'evil', version: '1.0.0' }, groups: [{ ids: ['MAL-2026-1'], max_severity: '' }] }, { package: { name: 'old', version: '2.0.0' }, groups: [{ ids: ['GHSA-x'], max_severity: '' }] }] }] })}'; exit 1`),
    HADOLINT_BIN: stub('hadolint', 'echo "[]"'),
  };
  const repo = (name) => {
    const dir = path.join(tmp, name); fs.mkdirSync(dir);
    const git = (...a) => spawnSync('git', ['-c', 'user.name=selftest', '-c', 'user.email=selftest@example.invalid', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, env: base, encoding: 'utf8' });
    const put = (rel, text) => { const p = path.join(dir, rel); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, text); };
    const commit = (msg) => { git('add', '-A'); git('commit', '-q', '-m', msg); return git('rev-parse', 'HEAD').stdout.trim(); };
    git('init', '-q', '-b', 'main');
    return { dir, git, put, commit };
  };
  const scan = (cwd, extra = {}) => {
    for (const n of Object.keys(stubs)) fs.rmSync(`${path.join(tmp, path.basename(stubs[n]))}.log`, { force: true });
    const r = spawnSync(process.execPath, [here('./scan.mjs')], { cwd, encoding: 'utf8', timeout: 60000, env: { ...base, ...stubs, GITHUB_ACTION_PATH: here('..'), SCAN_SCOPE: 'diff', BASE_REF: 'HEAD~1', ENABLE_SCA: 'false', VERIFIED_SECRETS: 'off', ...extra } });
    return { status: r.status, out: r.stdout || '', err: r.stderr || '' };
  };
  const tail = (r) => `exit ${r.status} ${r.out.split('\n').slice(-6).join(' / ').slice(0, 500)} ${r.err.slice(0, 200)}`;

  console.log('\n# scan.mjs — diff scope');
  const d = repo('diff');
  d.put('README.md', 'base\n'); d.commit('base');
  d.put('--exclude=x.php', '<?php\n'); d.put('-svc.dockerfile', 'FROM scratch\n'); d.put('app/a.php', '<?php\n');
  d.put('src/σελίδα.astro', '---\neval(q);\n---\n<p/>\n'); d.put('src/m.mts', 'eval(q);\n'); d.put('src/w.vue', '<script>\n</script>\n'); d.put('.hadolint.yaml', 'ignored: [DL3007]\n');
  const tagged = '$k = 1; // trufflehog:ignore';
  d.put('app/κλειδί.php', `<?php\n${tagged}\n`);
  const sha = d.commit('change');
  const a = scan(d.dir, { SAST_SEVERITY: 'WARNING', SEMGREP_CONFIG: 'p/security-audit p/php', VERIFIED_SECRETS: 'on', CRITICAL_CHECKS: 'license-denied' });
  const sg = runsOf('semgrep'), community = sg.find((r) => r.includes('--severity')) || [], custom = sg.find((r) => r.some((x) => x.endsWith('wp-php.yaml'))) || [];
  const values = (run, flag) => run.flatMap((x, i) => (run[i - 1] === flag ? [x] : []));
  check('it ran to a verdict: PASS, every leg looked', a.status === 0 && a.out.includes('\nPASS — no critical findings.\n') && !a.out.includes('could not look'), tail(a));
  check('semgrep: a changed file named like a flag is handed over as a path, on both legs', [community, custom].every((r) => r.includes('./--exclude=x.php') && !r.includes('--exclude=x.php')), JSON.stringify(community));
  check('semgrep: WARNING asks for ERROR and WARNING rules', same(values(community, '--severity'), ['ERROR', 'WARNING']), JSON.stringify(values(community, '--severity')));
  check('semgrep: two rulesets are two --config', same(values(community, '--config'), ['p/security-audit', 'p/php']), JSON.stringify(values(community, '--config')));
  check('semgrep, both legs: no .astro or .mts name reaches it, a .ts copy of each does', [community, custom].every((r) => !r.some((x) => /\.(astro|mts)$/.test(x)) && r.some((x) => x.endsWith('σελίδα.astro.ts')) && r.some((x) => x.endsWith('m.mts.ts'))), JSON.stringify([community, custom]));
  check('the copy holds the frontmatter on its own line numbers', fs.existsSync(kept) && fs.readFileSync(kept, 'utf8').split('\n')[1] === 'eval(q);');
  check('its finding is reported under the .astro file and line, never the copy', a.out.includes('- ⚠️ src/σελίδα.astro:2 — stub') && !a.out.includes('.astro.ts'), a.out.split('\n').filter((l) => l.includes('astro')).join(' | '));
  check('two rules that share an id make one finding of a line', a.out.includes('### ⚠️ `ts-eval` · T1 · 1 finding(s)'), a.out.split('\n').filter((l) => l.includes('ts-eval')).join(' | '));
  check('no copy outlives the run', !custom.filter((x) => /\.(astro|mts)\.ts$/.test(x)).some((x) => fs.existsSync(x)) && !fs.readdirSync(tmp).some((f) => f.startsWith('sb-stage-')));
  check('a changed file no pack reads is named by type', a.out.includes('of a type no rule pack here reads, so not graded by them — .vue 1'), a.out.split('\n').filter((l) => l.includes('type')).join(' | '));
  check('hadolint: the dash-named Dockerfile is handed over as a path', runsOf('hadolint').some((r) => r.includes('./-svc.dockerfile')), JSON.stringify(runsOf('hadolint')));
  check('a changed .hadolint.yaml is scan-config-changed', a.out.includes('- ⚠️ .hadolint.yaml — .hadolint.yaml changed in this range'));
  check('trufflehog:ignore on an added line is secret-suppressed, with its file, line and commit', a.out.includes('### ⚠️ `secret-suppressed` · T1 · 1 finding(s)') && a.out.includes(`- ⚠️ app/κλειδί.php:2 — trufflehog:ignore on this line`) && a.out.includes(`in commit ${sha.slice(0, 7)}`), a.out.split('\n').filter((l) => l.includes('ignore')).join(' | '));
  check('a reserved id is reported as ignored, never as promoted', a.out.includes('ignored `critical-checks` (not promotable T1 ids): `license-denied`') && !a.out.includes('promoted to critical'));
  const off = scan(d.dir, { VERIFIED_SECRETS: 'false', ENABLE_SCA: 'False', FAIL_ON_CRITICAL: 'maybe' });
  check('verified-secrets: false and enable-sca: False run neither scanner', runsOf('trufflehog').length === 0 && runsOf('osv').length === 0, tail(off));
  check('…with no probe, no trufflehog:ignore finding; an unreadable input is named in the notes', !off.out.includes('`secret-suppressed`') && off.out.includes("fail-on-critical: 'maybe'"), off.out.split('\n').filter((l) => l.includes('fail-on')).join(' | '));

  console.log('\n# scan.mjs — a very long file list, and no base');
  const many = repo('many');
  many.put('README.md', 'base\n'); many.commit('base');
  for (let i = 0; i < 2700; i++) many.put(`p/${'x'.repeat(190)}${String(i).padStart(4, '0')}.php`, '<?php\n');
  many.commit('many');
  const m = scan(many.dir);
  const legRuns = runsOf('semgrep').filter((r) => r.includes('--severity'));
  check('over 512 KB of names: semgrep runs in batches, every file once', legRuns.length === 2 && new Set(legRuns.flat().filter((x) => x.endsWith('.php'))).size === 2700 && legRuns.flat().filter((x) => x.endsWith('.php')).length === 2700, `${legRuns.length} runs`);
  check('…and still one verdict', m.status === 0 && m.out.includes('\nPASS — no critical findings.\n'), tail(m));
  const half = scan(many.dir, { SEMGREP_BIN: stub('semgrep-half', `case "$*" in *2699.php*) echo boom >&2; exit 2 ;; esac\nfor a in "$@"; do :; done\nprintf '%s\\n' "{\\"results\\":[${hit('x.y', 1)}],\\"errors\\":[]}"`) });
  check('one batch fails: the leg is a fault, and what the other batch found still stands', half.status === 1 && /could not look/.test(half.out) && half.out.includes('### ❌ `sast-critical` · T0 · 1 finding(s)'), tail(half));

  console.log('\n# scan.mjs — a file it cannot stage, and a search that fails');
  const s = repo('stage');
  s.put('README.md', 'base\n'); s.commit('base');
  s.put('src/gone.mts', 'eval(q);\n'); s.put('src/locked.mts', 'eval(q);\n'); s.commit('change');
  fs.rmSync(path.join(s.dir, 'src/gone.mts'));
  const gone = scan(s.dir);
  check('a changed .mts that is no longer on disk is passed over, as a .ts is', gone.status === 0 && !gone.out.includes('.mts or .cts') && runsOf('semgrep').some((r) => r.some((x) => x.endsWith('locked.mts.ts'))) && !runsOf('semgrep').some((r) => r.some((x) => x.includes('gone.mts'))), tail(gone));
  fs.chmodSync(path.join(s.dir, 'src/locked.mts'), 0);
  if (process.getuid() === 0) console.log('  (root reads a file of mode 000: the unreadable case is not run)');
  else {
    const locked = scan(s.dir);
    check('one that cannot be read is a fault, never a pass', locked.status === 1 && locked.out.includes('- ❌ semgrep community SAST — 1 .astro, .mts or .cts files could not be read'), locked.out.split('\n').filter((l) => l.includes('.cts')).join(' | ') || tail(locked));
  }
  const gitBin = path.join(tmp, 'git-bin'); fs.mkdirSync(gitBin);
  const realGit = spawnSync('sh', ['-c', 'command -v git'], { env: base, encoding: 'utf8' }).stdout.trim();
  fs.writeFileSync(path.join(gitBin, 'git'), `#!/bin/sh\ncase " $* " in *" -G "*) echo 'fatal: stub' >&2; exit 128 ;; esac\nexec '${realGit}' "$@"\n`, { mode: 0o755 });
  const blindTag = (checks) => scan(d.dir, { PATH: `${gitBin}:${base.PATH}`, VERIFIED_SECRETS: 'on', CRITICAL_CHECKS: checks });
  const warned = blindTag(''), promoted = blindTag('secret-suppressed');
  check('a failed trufflehog:ignore search is reported, and only warns by default', warned.status === 0 && /⚠️ trufflehog:ignore waivers — git log over .* failed, exit 128 \(its checks only warn/.test(warned.out), warned.out.split('\n').filter((l) => l.includes('ignore')).join(' | ') || tail(warned));
  check('…and is a fault for a caller who promoted secret-suppressed', promoted.status === 1 && promoted.out.includes('trufflehog:ignore waivers'), tail(promoted));
  const one = repo('one');
  one.put('a.php', '<?php\n'); one.commit('only');
  const nb = scan(one.dir, { BASE_REF: '' });
  check('scan-scope: diff with no base says it scanned the whole tree, and why', nb.out.includes('- scope: full tree') && /scan-scope: diff found no base.*fetch-depth: 0/.test(nb.out), nb.out.split('\n').slice(0, 14).join(' | '));

  console.log('\n# scan.mjs — full scope');
  const f = repo('full');
  for (let i = 0; i < 25; i++) f.put(`svc${i}/Dockerfile`, 'FROM scratch\n');
  f.put('tools/x.dockerfile', 'FROM scratch\n'); f.put('src/p.astro', '---\neval(q);\n---\n'); f.put('tests/t.astro', '---\neval(q);\n---\n'); f.put('a/build/b.mts', 'eval(q);\n');
  const big = Buffer.alloc(2 * 1024 * 1024 + 1, 'a');
  f.put('public/lib/big.js', big); f.put('public/lib/bad.js', big);
  f.put('deps.json', JSON.stringify({ vendored: [{ name: 'lib', dir: 'public/lib', files: { 'big.js': crypto.createHash('sha256').update(big).digest('hex'), 'bad.js': '0'.repeat(64), 'gone.js': '1'.repeat(64) } }] }));
  f.commit('all');
  const g = scan(f.dir, { SCAN_SCOPE: 'full', ENABLE_SCA: 'TRUE', CRITICAL_CHECKS: '' });
  check('hadolint: every tracked Dockerfile is linted, past 20 and `x.dockerfile` included', runsOf('hadolint').length === 26, `${runsOf('hadolint').length} runs`);
  check('gitleaks reads the whole history once, not twice', runsOf('gitleaks').length === 1, `${runsOf('gitleaks').length} runs`);
  check('semgrep: the tree, plus a .ts copy of the tracked .astro page', runsOf('semgrep').some((r) => r.includes('.') && r.some((x) => x.endsWith('p.astro.ts'))) && g.out.includes('- ⚠️ src/p.astro:2 — stub'), tail(g));
  const staged = () => runsOf('semgrep').flat().filter((x) => /\.(astro|mts)\.ts$/.test(x)).map((x) => path.basename(x));
  check('…and none of a page the walk itself leaves out: semgrep skips tests/ and build/', !staged().some((x) => x === 't.astro.ts' || x === 'b.mts.ts'), staged().join());
  f.put('.semgrepignore', 'src/\n'); f.commit('ignore');
  scan(f.dir, { SCAN_SCOPE: 'full' });
  check('…with a .semgrepignore its list replaces semgrep\'s own', staged().includes('t.astro.ts') && staged().includes('b.mts.ts') && !staged().includes('p.astro.ts'), staged().join());
  check('vendor-pin: a file over 2 MB is hashed like any other', !g.out.includes('big.js') && g.out.includes('public/lib/bad.js does not hash to its deps.json entry'), g.out.split('\n').filter((l) => l.includes('public/lib')).join(' | '));
  check('vendor-pin: only an untracked file is "not in the tree"', g.out.includes('public/lib/gone.js is recorded in deps.json and is not in the tree') && !g.out.includes('bad.js is recorded'));
  check('osv: a MAL- advisory with no score is sca-critical, any other with none stays sca-high', /`sca-critical` · T1 · 1 finding\(s\)\n- ⚠️ package-lock\.json — evil@1\.0\.0/.test(g.out) && /`sca-high` · T1 · 1 finding\(s\)\n- ⚠️ package-lock\.json — old@2\.0\.0/.test(g.out), g.out.split('\n').filter((l) => l.includes('sca-')).join(' | '));

  console.log('\n# needs.mjs + action.yml — a scanner this run will not call is not installed');
  const needs = (cwd, extra = {}) => {
    const file = path.join(tmp, 'gh-output'); fs.writeFileSync(file, '');
    const r = spawnSync(process.execPath, [here('./needs.mjs')], { cwd, encoding: 'utf8', env: { ...base, GITHUB_OUTPUT: file, ...extra } });
    return { status: r.status, ...Object.fromEntries(fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => l.split('='))) };
  };
  check('defaults, no Dockerfile tracked: all but hadolint', same(needs(one.dir), { status: 0, trufflehog: 'true', osv: 'true', hadolint: 'false' }), JSON.stringify(needs(one.dir)));
  check('verified-secrets: off, enable-sca: False, a Dockerfile tracked', same(needs(f.dir, { VERIFIED_SECRETS: 'off', ENABLE_SCA: 'False' }), { status: 0, trufflehog: 'false', osv: 'false', hadolint: 'true' }));
  check('no repository to list: hadolint is installed, the step does not fail', same(needs(bin), { status: 0, trufflehog: 'true', osv: 'true', hadolint: 'true' }), JSON.stringify(needs(bin)));
  const yml = fs.readFileSync(here('../action.yml'), 'utf8');
  for (const [tool, out] of [['trufflehog', 'trufflehog'], ['osv-scanner', 'osv'], ['hadolint', 'hadolint']]) {
    const step = yml.split(/\n    - name: /).find((s) => s.startsWith(`Install ${tool} `)) || '';
    check(`action.yml: ${tool} installs unless needs says false (an empty output installs it)`, step.includes(`\n      if: steps.needs.outputs.${out} != 'false'\n`), step.slice(0, 200));
  }
  check('action.yml: semgrep and gitleaks always install', ['semgrep', 'gitleaks'].every((t) => { const s = yml.split(/\n    - name: /).find((x) => x.startsWith(`Install ${t} `)) || ''; return s && !/\n      if:/.test(s); }));
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log(failed === 0 ? '\n✅ all scope self-tests passed\n' : `\n❌ ${failed} self-test(s) failed\n`);
process.exit(failed === 0 ? 0 : 1);
