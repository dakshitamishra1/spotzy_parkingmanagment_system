import { afterEach, expect, test, vi } from 'vitest'
import { createClient, apiRoot } from './client.js'

const reply = (status, data) => Promise.resolve(Response.json(data, { status }))
const token = access_token => reply(200, { access_token })
afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

test('simultaneous 401 responses share a rotation and retry with the new bearer', async () => {
  const mock = vi.fn()
    .mockImplementationOnce(() => token('old'))
    .mockImplementationOnce(() => reply(401, {}))
    .mockImplementationOnce(() => reply(401, {}))
    .mockImplementationOnce(() => token('new'))
    .mockImplementation(() => reply(200, { ok: true }))
  vi.stubGlobal('fetch', mock)
  const client = createClient(vi.fn())
  await client.refresh()
  const results = await Promise.all([client.request('/auth/me'), client.request('/admin/dashboard')])
  expect(results).toEqual([{ ok: true }, { ok: true }])
  expect(mock.mock.calls.map(([url]) => url.slice(apiRoot.length))).toEqual([
    '/auth/refresh', '/auth/me', '/admin/dashboard', '/auth/refresh', '/auth/me', '/admin/dashboard',
  ])
  for (const [, options] of mock.mock.calls.slice(-2)) {
    expect(options.headers.Authorization).toBe('Bearer new')
  }
  expect(mock.mock.calls[3][1]).toMatchObject({
    credentials: 'include', method: 'POST', headers: { 'X-Spotzy-CSRF': '1' },
  })
})

test.each([true, false])('failed renewal or retry clears access without looping (renewed %s)', async renewed => {
  const mock = vi.fn().mockImplementationOnce(() => token('expired'))
    .mockImplementationOnce(() => reply(401, {}))
    .mockImplementationOnce(() => renewed ? token('still-invalid') : reply(401, {}))
    .mockImplementation(() => reply(401, {}))
  vi.stubGlobal('fetch', mock)
  const clear = vi.fn()
  const client = createClient(clear)
  await client.refresh()
  await expect(client.request('/auth/me')).rejects.toMatchObject({ status: 401 })
  await expect(client.request('/auth/me')).rejects.toMatchObject({ status: 401 })
  expect(mock).toHaveBeenCalledTimes(renewed ? 4 : 3)
  expect(clear).toHaveBeenCalledOnce()
})

test('two tabs use the same exclusive browser lock for cookie rotation', async () => {
  let queue = Promise.resolve()
  const request = vi.fn((key, callback) => {
    queue = queue.then(callback)
    return queue
  })
  vi.stubGlobal('navigator', { locks: { request } })
  let active = 0
  let peak = 0
  vi.stubGlobal('fetch', async () => {
    peak = Math.max(peak, ++active)
    await Promise.resolve()
    active--
    return token('test-token')
  })
  const a = createClient(vi.fn())
  const b = createClient(vi.fn())
  await Promise.all([a.refresh(), a.refresh(), b.refresh()])
  expect(request.mock.calls.map(([key]) => key)).toEqual(['spotzy-session', 'spotzy-session'])
  expect(peak).toBe(1)
})

test('an old response cannot restore credentials after session invalidation', async () => {
  const pending = Promise.withResolvers()
  vi.stubGlobal('fetch', () => pending.promise)
  const client = createClient(vi.fn())
  const rotation = client.refresh()
  client.clear()
  pending.resolve(await token('late'))
  await expect(rotation).rejects.toMatchObject({ status: 401 })
  await expect(client.request('/auth/me')).rejects.toMatchObject({ status: 401 })
})
