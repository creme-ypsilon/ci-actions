// security-baseline Astro/TS rule self-test fixture (semgrep --test).
// Each block isolates ONE rule. Run: semgrep --test --config rules/astro-ts.yaml rules/selftest/astro-ts.ts

declare const cp: any, AsyncStorage: any, SecureStore: any, Astro: any, req: any, env: any;

// ---- ts-dynamic-code-exec ----
function evalBad(input: string) {
  // ruleid: ts-dynamic-code-exec
  return new Function('ctx', input);
}
function evalOk() {
  // ok: ts-dynamic-code-exec
  return new Function('a', 'b', 'return a + b');
}

// ---- ts-child-process-dynamic ----
async function cpBad(host: string) {
  // ruleid: ts-child-process-dynamic
  cp.execSync(`ping -c1 ${host}`);
}
function cpOk() {
  // ok: ts-child-process-dynamic
  cp.execSync('git rev-parse HEAD');
}

// ---- ts-public-env-secret-leak ----
function pubSecretBad() {
  // ruleid: ts-public-env-secret-leak
  return import.meta.env.PUBLIC_STRIPE_SECRET_KEY;
}
function pubSecretOk() {
  // ok: ts-public-env-secret-leak
  return import.meta.env.PUBLIC_GA4_ID;
}

// ---- ts-ssrf-request-derived-fetch ----
async function ssrfBad() {
  const target = new URL(req.url).searchParams.get('u');
  // ruleid: ts-ssrf-request-derived-fetch
  return fetch(target);
}
async function ssrfOk() {
  // ok: ts-ssrf-request-derived-fetch
  return fetch(`${env.FIXED_BASE}/wp-json/wc/v3/stock`);
}
async function ssrfOkBodyTainted() {
  const body = await req.json();
  // ok: ts-ssrf-request-derived-fetch
  return fetch(`${env.FIXED_BASE}/save`, { method: 'POST', body: JSON.stringify(body) });
}
async function ssrfOkFixedOriginProxy() {
  const skus = new URL(req.url).searchParams.get('skus');
  // ok: ts-ssrf-request-derived-fetch
  return fetch(`${env.FIXED_BASE}?skus=${encodeURIComponent(skus)}`);
}

// ---- ts-open-redirect ----
function redirBad() {
  const next = Astro.url.searchParams.get('next');
  // ruleid: ts-open-redirect
  return Astro.redirect(next);
}
function redirOk() {
  // ok: ts-open-redirect
  return Astro.redirect('/');
}

// ---- ts-rn-token-in-asyncstorage ----
async function storeBad(jwt: string) {
  // ruleid: ts-rn-token-in-asyncstorage
  await AsyncStorage.setItem('auth_token', jwt);
}
async function storeOk(jwt: string) {
  // ok: ts-rn-token-in-asyncstorage
  await SecureStore.setItemAsync('auth_token', jwt);
}

// ---- ts-cleartext-http-fetch ----
async function httpBad() {
  // The community react-insecure-request (p/security-audit, ERROR) fires here too, so this
  // repo's own self-scan reported a T0 critical on the fixture. The nosemgrep names only that
  // rule: this pack's rule still fires on this line, in `semgrep --test` and in the self-scan
  // (rn-cleartext-http). Excluding rules/selftest/ instead would drop every fixture finding,
  // the smoke's only proof that the vendored packs load through scan.mjs.
  // ruleid: ts-cleartext-http-fetch
  return fetch('http://api.portal.example/flights'); // nosemgrep: typescript.react.security.react-insecure-request.react-insecure-request
}
async function httpOk() {
  // ok: ts-cleartext-http-fetch
  return fetch('https://api.portal.example/flights');
}

// ---- ts-secret-in-log ----
function logBad() {
  // ruleid: ts-secret-in-log
  console.error('debug', env.MYPOS_PRIVATE_KEY);
}
function logOk() {
  // ok: ts-secret-in-log
  console.error('mypos signature generation failed');
}

// ---- ts-turnstile-test-sitekey ----
function turnstileBad() {
  // ruleid: ts-turnstile-test-sitekey
  return import.meta.env.PUBLIC_TURNSTILE_SITE_KEY || '0x0000000000000000000000';
}
function turnstileOk() {
  // ok: ts-turnstile-test-sitekey
  return import.meta.env.PUBLIC_TURNSTILE_SITE_KEY;
}

// ---- ts-cors-wildcard (T2 advisory) ----
function corsBad(h: Headers) {
  // ruleid: ts-cors-wildcard
  h.set('Access-Control-Allow-Origin', '*');
}
function corsOk(h: Headers) {
  // ok: ts-cors-wildcard
  h.set('Access-Control-Allow-Origin', 'https://www.shop.example');
}

// ---- an interpolated template is not a literal ----
function evalTemplates(x: string) {
  // ruleid: ts-dynamic-code-exec
  eval(`run(${x})`);
  // ruleid: ts-dynamic-code-exec
  const f = new Function('a', `return ${x}`);
  // ok: ts-dynamic-code-exec
  eval(`run(1)`);
  // ok: ts-dynamic-code-exec
  const g = new Function('a', `return a`);
  return [f, g];
}

// ---- child_process by named import ----
import { execSync, spawn as start } from 'node:child_process';
import { exec } from './queue';
function namedImports(host: string) {
  // ruleid: ts-child-process-named-import
  execSync(`ping ${host}`);
  // ok: ts-child-process-named-import
  execSync('git rev-parse HEAD');
  // ok: ts-child-process-named-import
  exec(host);
  return start;
}

// ---- ts-secret-in-log, a name that ends in _SECRET_KEY ----
function logKeys(env: Record<string, string>) {
  // ruleid: ts-secret-in-log
  console.log('cfg', env.STRIPE_SECRET_KEY);
  // ok: ts-secret-in-log
  console.log('cfg', env.PUBLIC_SITE_KEY);
}

// ---- open redirect through the context object, or a redirect taken from it ----
export const GET = async (ctx: any) => {
  const next = new URL(ctx.request.url).searchParams.get('next');
  // ruleid: ts-open-redirect
  return ctx.redirect(next, 302);
};
export const POST = async ({ request, redirect }: any) => {
  const next = new URL(request.url).searchParams.get('next');
  // ruleid: ts-open-redirect
  return redirect(next);
};
export const PUT = async ({ redirect }: any) => {
  // ok: ts-open-redirect
  return redirect('/account');
};

// ---- Cloudflare's published Turnstile test keys ----
function testKeys() {
  // ruleid: ts-turnstile-test-sitekey
  const a = '1x00000000000000000000AA';
  // ruleid: ts-turnstile-test-sitekey
  const b = '2x0000000000000000000000000000000AA';
  // ok: ts-turnstile-test-sitekey
  const c = '0x4AAAAAAAsitekey';
  return [a, b, c];
}
