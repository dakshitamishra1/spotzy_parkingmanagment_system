import { strict as assert } from 'node:assert'
import { env } from 'node:process'
import { build } from 'vite'

// Use independent production builds without changing dist or any local .env file.
async function bundle(origin) {
  env.VITE_API_ORIGIN = origin
  const result = await build({ logLevel: 'silent', build: { write: false } })
  return result.output.filter(item => item.type === 'chunk').map(item => item.code).join('')
}

for (const origin of ['', 'https://api.spotzy.example']) {
  const code = await bundle(origin)
  assert.ok(!code.includes('http://localhost:8000'), 'Unexpected local API fallback')
  assert.ok(code.includes(origin || 'window.location.origin'), 'Missing production origin')
}
for (const invalid of [
  'http://api.spotzy.example',
  'https://api.spotzy.example/path',
  'https://username@api.spotzy.example',
  'https://api.spotzy.example?test=1',
  'https://*.spotzy.example',
]) {
  await assert.rejects(bundle(invalid), /Set VITE_API_ORIGIN/)
}
console.log('Production API origin checks passed.')
