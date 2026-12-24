// A pa11y runner that stops the audit of a page answered with an HTTP error: pa11y never reads the
// status, so a 404 inside the site's chrome passed. Throwing makes pa11y-ci say "Failed to run", and
// audit.sh reads the status off the error's text: keep the two in step.
'use strict';

// Chromium's own navigation, never a preflight: a WAF refuses curl where Chromium passes. 0 or absent
// is unknown, and says nothing. pa11y serializes `run` into the page, so it can reach nothing out here.
const run = async () => {
  const [nav] = performance.getEntriesByType('navigation');
  const status = nav ? nav.responseStatus : 0;
  if (!(status >= 400)) return [];
  const err = new Error(`the page answered HTTP ${status}, so it was not audited`);
  err.stack = `Error: ${err.message}`; // puppeteer reports the stack, whose frames name this file, not the page
  throw err;
};

module.exports = { scripts: [], supports: '^10.0.0', run };
