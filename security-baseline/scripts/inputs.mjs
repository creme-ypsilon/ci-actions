// security-baseline inputs — the action's strings, read ONE way by scan.mjs (what to run) and needs.mjs
// (what to install). PURE: the caller hands the environment and, for a path, the test of its existence.
// A GitHub input is always a string, so a quoted `False` or `TRUE` arrives as written; compared with
// 'true' and 'false' alone, each silently took the other branch. Case no longer matters, and a value
// that is neither keeps the default and is named in the report (`odd`): a gate that blocks by default
// is never switched off by a typo, nor a report-mode switched on by one.
const RANK = ['ERROR', 'WARNING', 'INFO'];

export function readInputs(env, { exists = () => false } = {}) {
  const odd = [];
  const text = (v) => String(v == null ? '' : v).trim();
  const bool = (input, raw, dflt) => {
    const v = text(raw).toLowerCase();
    if (v === '' || v === String(dflt)) return dflt;
    if (v === String(!dflt)) return !dflt;
    odd.push(`${input}: '${text(raw)}' is neither true nor false, read as ${dflt}`);
    return dflt;
  };
  const scope = text(env.SCAN_SCOPE).toLowerCase() || 'diff';
  if (scope !== 'diff' && scope !== 'full') odd.push(`scan-scope: '${text(env.SCAN_SCOPE)}' is neither diff nor full, read as full`);
  // An egress opt-out is honoured however it is spelled: `false` is off, never "not the word off".
  const verified = text(env.VERIFIED_SECRETS).toLowerCase() || 'auto';
  if (!['auto', 'on', 'true', 'off', 'false'].includes(verified)) odd.push(`verified-secrets: '${text(env.VERIFIED_SECRETS)}' is not auto, on or off, read as auto`);
  // semgrep's --severity selects a level, not a floor: `WARNING` alone runs no ERROR rule at all
  // (measured on 1.178.0), while the input is documented as the minimum that blocks.
  const severity = text(env.SAST_SEVERITY).toUpperCase() || 'ERROR';
  const config = text(env.SEMGREP_CONFIG) || 'p/security-audit';
  return {
    failOnCritical: bool('fail-on-critical', env.FAIL_ON_CRITICAL, true),
    reportMode: bool('report-mode', env.REPORT_MODE, false),
    enableSca: bool('enable-sca', env.ENABLE_SCA, true),
    enableHistory: bool('enable-secrets-history', env.ENABLE_SECRETS_HISTORY, true),
    verifiedSecrets: verified !== 'off' && verified !== 'false',
    scope: scope === 'diff' ? 'diff' : 'full',
    severities: RANK.includes(severity) ? RANK.slice(0, RANK.indexOf(severity) + 1) : [severity],
    // Several rulesets, separated by commas or whitespace; a path that exists is one, spaces and all.
    semgrepConfigs: exists(config) ? [config] : config.split(/[\s,]+/).filter(Boolean),
    odd,
  };
}
