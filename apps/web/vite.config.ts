import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';

// Three entry pages served by the bank: the customer app, the server panel,
// and the Oscar attacker console. In dev, /api and /events proxy to the server.
export default defineConfig({
  plugins: [react()],
  server: {
    host: true,
    port: 5173,
    proxy: {
      '/api': { target: 'http://127.0.0.1:8080', changeOrigin: true },
      '/panel': { target: 'http://127.0.0.1:8080', changeOrigin: true },
      '/oscar': { target: 'http://127.0.0.1:9090', changeOrigin: true },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      input: {
        app: fileURLToPath(new URL('./app.html', import.meta.url)),
        panel: fileURLToPath(new URL('./panel.html', import.meta.url)),
        oscar: fileURLToPath(new URL('./oscar.html', import.meta.url)),
        labs: fileURLToPath(new URL('./labs.html', import.meta.url)),
      },
    },
  },
});
