import type { NextConfig } from "next";

// Static export only: the SAFE service (FastAPI) serves these files; there is no Node.js server at runtime.
const nextConfig: NextConfig = {
  output: "export",
  trailingSlash: false,
  images: { unoptimized: true },
  poweredByHeader: false,
  reactStrictMode: true,
  productionBrowserSourceMaps: false,
  // Deterministic export (no random build id): the packaged assets are reproducible and reviewable.
  generateBuildId: async () => "safe-console",
  turbopack: {
    rules: {
      "*.css": { loaders: ["@tailwindcss/turbopack"], as: "*.css" },
    },
  },
};

export default nextConfig;
