import { defineConfig, mergeConfig } from 'vitest/config'
import base from './vite.config.js'

// Only the pytest harness starts the disposable API and produces test mail.
export default mergeConfig(base, defineConfig({
  test: {
    include: ['integration/registration.jsx'],
    testTimeout: 20000,
  },
}))
