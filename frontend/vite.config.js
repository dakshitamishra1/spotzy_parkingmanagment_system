import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [
    react(),
    {
      name: 'check-api-origin',
      apply: 'build',
      configResolved({ env }) {
        const value = env.VITE_API_ORIGIN
        if (!value) return
        const api = URL.parse(value)
        if (!api || api.protocol !== 'https:' || api.username || api.password ||
            api.pathname !== '/' || api.search || api.hash || api.hostname.includes('*')) {
          throw new Error('Set VITE_API_ORIGIN to an HTTPS origin or leave it empty for same-origin hosting.')
        }
      },
    },
  ],
  server: {
    // Match the frontend origin allowed by FastAPI.
    port: 5173,
    strictPort: true,
  },
  test: {
    environment: 'jsdom',
  },
})
