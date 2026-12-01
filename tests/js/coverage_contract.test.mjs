import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

test("the Node job supplies first-party browser coverage to Sonar", (t) => {
  const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
  const templatesRoot = resolve(repoRoot, process.env.CI_TEMPLATES_REPO || "../ci-templates");
  if (!process.env.CI_TEMPLATES_REPO && !existsSync(templatesRoot)) {
    t.skip("private CI contract checks require a local ci-templates checkout or CI_TEMPLATES_REPO");
    return;
  }
  const publicCI = readFileSync(new URL("../../.gitlab-ci.yml", import.meta.url), "utf8");
  const refs = [...publicCI.matchAll(/^[ \t]*ref:[ \t]*([0-9a-f]{40})[ \t]*\r?$/gm)];
  assert.equal(refs.length, 1, "public CI config must pin one full commit SHA");
  const ci = execFileSync("git", ["-C", templatesRoot, "show", `${refs[0][1]}:projects/packmon.yml`], {
    encoding: "utf8",
  });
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
  assert.deepEqual(coverageExclusions.trim().split(","), coverageOnlyExclusions);
});
