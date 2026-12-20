import tseslint from "@typescript-eslint/eslint-plugin";
import tsparser from "@typescript-eslint/parser";

// The protocol v1 bindings are generated types (ADR 0360, ADR 0365). They're reached only
// through src/protocol/schema.ts, and only as types, so nothing redeclares or bundles them.
const generatedPath = {
  group: ["**/protocol/v1/**"],
  message: "Import protocol v1 types from src/protocol/schema.ts.",
};
const generatedAlias = {
  name: "@superbot/protocol-v1",
  message: "Import protocol v1 types from src/protocol/schema.ts.",
};

export default [
  {
    files: ["**/*.{ts,tsx}"],
    languageOptions: { parser: tsparser },
    plugins: { "@typescript-eslint": tseslint },
    rules: {
      "@typescript-eslint/no-unused-vars": ["warn", { argsIgnorePattern: "^_" }],
      "@typescript-eslint/no-restricted-imports": ["error", { paths: [generatedAlias], patterns: [generatedPath] }],
    },
  },
  {
    files: ["src/protocol/schema.ts"],
    rules: {
      "@typescript-eslint/no-restricted-imports": [
        "error",
        { paths: [{ ...generatedAlias, allowTypeImports: true, message: "The generated bindings are types only." }], patterns: [generatedPath] },
      ],
    },
  },
];
