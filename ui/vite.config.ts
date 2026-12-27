import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

// Vendor chunks. Vite 8 bundles with Rolldown, which takes groups here in place of Rollup's manualChunks object.
const pkgs = (...names: string[]) => new RegExp(`[\\\\/]node_modules[\\\\/](?:${names.join("|")})[\\\\/]`);

export default defineConfig({
  plugins: [react()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
  server: {
    port: 5173,
    proxy: {
      "/api": { target: "http://localhost:8480", changeOrigin: true },
      "/metrics": { target: "http://localhost:8480", changeOrigin: true },
    },
  },
  build: {
    outDir: "dist",
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: "react", test: pkgs("react", "react-dom", "react-router", "react-router-dom", "scheduler") },
            { name: "charts", test: pkgs("recharts") },
            { name: "geo", test: pkgs("d3-geo", "topojson-client") },
            { name: "markdown", test: pkgs("react-markdown", "remark-gfm") },
          ],
        },
      },
    },
  },
});
