import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-aes-modes/',
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: 'aes-modes-python-kit.zip', prefix: 'aes-modes-python-kit' }),
  ],
  build: {
    outDir: 'dist',
    sourcemap: true,
    rollupOptions: {
      input: { index: 'index.html' },
    },
  },
});
