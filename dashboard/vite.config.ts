import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// `npm run build` writes straight into the Python package so `aegis serve`
// can host the dashboard without Node installed.
export default defineConfig({
  plugins: [react()],
  build: { outDir: "../aegis/gateway/static", emptyOutDir: true },
  server: {
    proxy: { "/api": "http://127.0.0.1:8000", "/v1": "http://127.0.0.1:8000" },
  },
});
