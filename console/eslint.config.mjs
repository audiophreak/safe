import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";
import prettier from "eslint-config-prettier/flat";

export default defineConfig([
  ...nextVitals,
  ...nextTs,
  {
    rules: {
      // Hostile display content: never inject raw HTML.
      "react/no-danger": "error",
      "no-restricted-properties": [
        "error",
        { object: "localStorage", property: "setItem", message: "The console stores nothing in browser storage (AC-M6-03)." },
      ],
    },
  },
  prettier,
  globalIgnores([".next/**", "out/**", "build/**", "next-env.d.ts"]),
]);
