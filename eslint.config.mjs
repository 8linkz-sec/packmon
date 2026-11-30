import js from "@eslint/js";

const browserGlobals = {
  document: "readonly",
  Event: "readonly",
  localStorage: "readonly",
  navigator: "readonly",
  Number: "readonly",
  URL: "readonly",
  window: "readonly",
};

const nodeGlobals = {
  console: "readonly",
  Date: "readonly",
  Error: "readonly",
  Intl: "readonly",
  Map: "readonly",
  module: "readonly",
  Number: "readonly",
  Object: "readonly",
  process: "readonly",
  Promise: "readonly",
  Set: "readonly",
  setImmediate: "readonly",
  String: "readonly",
  URL: "readonly",
};

export default [
  {
    ignores: [
      "internal/web/static/htmx.min.js",
      "internal/web/static/tailwind.css",
      "node_modules/**",
    ],
  },
  js.configs.recommended,
  {
    files: [
      "internal/web/static/auto-refresh.js",
      "internal/web/static/form-actions.js",
      "internal/web/static/htmx-regions.js",
      "internal/web/static/locale-format.js",
      "internal/web/static/theme-init.js",
    ],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "script",
      globals: browserGlobals,
    },
  },
  {
    files: ["scripts/build-web-assets.mjs", "tests/js/*.test.mjs"],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "module",
      globals: nodeGlobals,
    },
  },
];
