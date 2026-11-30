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
  assert.match(ci, /sonar\.exclusions=[^\n]*eslint\.config\.mjs/);
  assert.match(ci, /sonar\.exclusions=[^\n]*scripts\/build-web-assets\.mjs/);
});
