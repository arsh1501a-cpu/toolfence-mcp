const fallbackConfig = [
  {
    ignores: [
      "node_modules/**",
      "dist/**",
      "build/**",
      ".venv/**",
      "src_ts/**",
      "toolfence/web_ui/js/**"
    ]
  },
  {
    files: [
      "tests_ts/**/*.mjs",
      "toolfence/web_ui/runtime-config.js",
      "eslint.config.mjs"
    ],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "module",
      globals: {
        window: "readonly",
        document: "readonly",
        console: "readonly",
        process: "readonly"
      }
    },
    rules: {
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-undef": "error",
      "no-unused-vars": "error"
    }
  }
];

async function buildConfig() {
  try {
    const [{ default: js }, { default: globals }, { default: tseslint }] = await Promise.all([
      import("@eslint/js"),
      import("globals"),
      import("typescript-eslint")
    ]);
    return tseslint.config(
      {
        ignores: [
          "node_modules/**",
          "dist/**",
          "build/**",
          ".venv/**",
          "toolfence/web_ui/js/**"
        ]
      },
      js.configs.recommended,
      ...tseslint.configs.recommended,
      {
        files: [
          "src_ts/**/*.ts",
          "tests_ts/**/*.mjs",
          "toolfence/web_ui/runtime-config.js",
          "eslint.config.mjs"
        ],
        languageOptions: {
          ecmaVersion: 2022,
          sourceType: "module",
          globals: {
            ...globals.browser,
            ...globals.node
          }
        },
        rules: {
          "no-eval": "error",
          "no-implied-eval": "error",
          "no-new-func": "error",
          "@typescript-eslint/no-explicit-any": "error"
        }
      }
    );
  } catch {
    return fallbackConfig;
  }
}

export default await buildConfig();
