import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';
export default defineConfig({
  base: '/crypto-lab-ake-ladder/',
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'ake-ladder-python-kit.zip', prefix: 'ake-ladder-python-kit' }),
  ],
  test: { include: ['src/**/*.test.ts'] },
});
