import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

test("the Node job supplies first-party browser coverage to Sonar", () => {
  const ci = readFileSync(new URL("../../.gitlab-ci.yml", import.meta.url), "utf8");
  const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8"));

  assert.match(pkg.scripts["test:js"], /--experimental-test-coverage/);
  assert.match(pkg.scripts["test:js"], /test-coverage-include="internal\/web\/static\/\*\.js"/);
  assert.match(ci, /NODE_SCRIPTS:.*test:js/);
  assert.match(ci, /node-check:\s*\n\s*artifacts:[\s\S]*?coverage\/lcov\.info/);
  assert.match(ci, /sonarqube:[\s\S]*?needs:[\s\S]*?job: node-check/);
  assert.match(ci, /sonar\.javascript\.lcov\.reportPaths=coverage\/lcov\.info/);
  assert.match(ci, /sonar\.test\.inclusions=[^\n]*tests\/js\/\*\.test\.mjs/);
  const sourceExclusions = ci.match(/^\s+-Dsonar\.exclusions=([^\n]+)$/m)?.[1] || "";
  const coverageExclusions = ci.match(/^\s+-Dsonar\.coverage\.exclusions=([^\n]+)$/m)?.[1] || "";
  const coverageOnlyExclusions = [
    "eslint.config.mjs",
    "scripts/build-web-assets.mjs",
    // This Go helper is invoked by other packages' tests, outside its own coverage profile.
    "internal/testutil/posix_modes.go",
  ];
  for (const path of coverageOnlyExclusions) {
    assert.ok(!sourceExclusions.includes(path), `${path} must stay in source analysis`);
  }
  assert.deepEqual(coverageExclusions.split(","), coverageOnlyExclusions);
});
