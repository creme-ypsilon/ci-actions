// needs.mjs — which optional scanners this run will call, so action.yml installs only those: a caller
// who turned a scanner off must not fail on its download. Writes trufflehog=, osv= and hadolint= to
// $GITHUB_OUTPUT, each true or false, read the way scan.mjs reads the same inputs (inputs.mjs) and with
// its own Dockerfile test (targets.mjs). Every doubt installs: a listing that fails says hadolint=true,
// and a crash writes nothing, which action.yml's `!= 'false'` takes as true.
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { readInputs } from './inputs.mjs';
import { isDockerfile } from './targets.mjs';

const giveUp = (e) => {
  try { fs.writeSync(1, `security-baseline: could not tell which scanners this run needs, so all are installed — ${String(e && e.message || e).split('\n')[0]}\n`); } catch { /* the exit code still says it */ }
  process.exit(0);
};
process.on('uncaughtException', giveUp);
process.on('unhandledRejection', giveUp);

const { enableSca, verifiedSecrets } = readInputs(process.env);
const ls = spawnSync('git', ['ls-files', '-z'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 30000 });
const hadolint = ls.status !== 0 || !!ls.error || ls.stdout.split('\0').some(isDockerfile);
const out = `trufflehog=${verifiedSecrets}\nosv=${enableSca}\nhadolint=${hadolint}\n`;
if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, out);
fs.writeSync(1, `scanners beyond semgrep and gitleaks: ${out.trim().split('\n').join(' ')}\n`);
