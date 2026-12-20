import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  base: "/static/",
  plugins: [react()],
  build: {
    outDir: "../internal/web/static",
    emptyOutDir: true,
    cssCodeSplit: true,
    assetsInlineLimit: 0,
    rollupOptions: {
      output: {
        entryFileNames: "app.js",
        chunkFileNames: "chunk-[name].js",
        manualChunks(id) {
          if (
            id.includes("node_modules/react/") ||
            id.includes("node_modules/react-dom/") ||
            id.includes("node_modules/scheduler/")
          ) {
            return "react";
          }
          if (
            id.includes("node_modules/@xyflow/") ||
            id.includes("node_modules/d3-") ||
            id.includes("node_modules/zustand/")
          ) {
            return "xyflow";
          }
          return undefined;
        },
        assetFileNames: (assetInfo) => {
          const name = assetInfo.names?.[0] ?? assetInfo.name ?? "";
          if (name === "index.css" || name === "style.css" || name === "main.css") {
            return "app.css";
          }
          if (name.endsWith(".css")) {
            return "chunk-[name][extname]";
          }
          return "asset-[name][extname]";
        },
      },
    },
  },
});
