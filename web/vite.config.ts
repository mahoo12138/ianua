import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import type { UserConfig } from "vite";

export default {
  base: "./",
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks: {
          "vendor-react": ["react", "react-dom", "react-router-dom"],
          "vendor-ui": ["@base-ui/react", "lucide-react"],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:18099",
      "/avatars": "http://127.0.0.1:18099",
      "/branding.css": "http://127.0.0.1:18099",
      "/portal-assets": "http://127.0.0.1:18099",
      "/oauth": "http://127.0.0.1:18099",
      "/login": "http://127.0.0.1:18099",
      "/logout": "http://127.0.0.1:18099",
      "/registration": "http://127.0.0.1:18099",
      "/recovery": "http://127.0.0.1:18099",
      "/verification": "http://127.0.0.1:18099",
      "/consent": "http://127.0.0.1:18099",
      "/mfa": "http://127.0.0.1:18099",
      "/webauthn": "http://127.0.0.1:18099",
    },
  },
} satisfies UserConfig;
