// A production build can share the web origin through a reverse proxy.
const origin = import.meta.env.VITE_API_ORIGIN ||
  (import.meta.env.DEV ? 'http://localhost:8000' : window.location.origin)
export const apiRoot = new URL('/api/v1', origin).href

export class ApiError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

async function send(path, method, body, token) {
  const headers = { Accept: 'application/json' }
  if (method === 'POST') headers['X-Spotzy-CSRF'] = '1'
  if (body) headers['Content-Type'] = 'application/json'
  if (token) headers.Authorization = 'Bearer ' + token
  let response
  try {
    response = await fetch(apiRoot + path, {
      method, headers, credentials: 'include', cache: 'no-store',
      redirect: 'error', body: JSON.stringify(body), signal: AbortSignal.timeout(15000),
    })
  } catch {
    throw new ApiError(0, 'Could not reach Spotzy. Check your connection and try again.')
  }
  if (response.status === 204) return
  const data = await response.json().catch(() => null)
  if (!response.ok) {
    let message = 'Something went wrong. Please try again.'
    if (response.status === 429) {
      const seconds = Number(response.headers.get('Retry-After'))
      message = seconds > 0 ? 'Too many attempts. Try again in ' + seconds + ' seconds.' : 'Too many attempts. Try again shortly.'
    } else if (response.status === 422) {
      message = 'Check the details you entered and try again.'
    } else if (response.status < 500 && typeof data?.detail === 'string') {
      message = data.detail
    }
    throw new ApiError(response.status, message)
  }
  if (!data) throw new ApiError(502, 'Unexpected response from Spotzy.')
  return data
}

// Serialize operations that can replace or remove the shared HttpOnly cookie.
// Another tab will then send the replacement cookie, never our previous one.
function withCookieLock(operation) {
  return navigator.locks
    ? navigator.locks.request('spotzy-session', operation)
    : operation()
}

export function createClient(onExpired) {
  let access = null
  let generation = 0
  let refreshing

  function clear() {
    generation++
    access = null
    refreshing = undefined
    onExpired()
  }

  function assertCurrent(version) {
    if (version !== generation) throw new ApiError(401, 'Your session has changed. Sign in again.')
  }

  function start(path, body) {
    const version = generation
    return withCookieLock(async () => {
      assertCurrent(version)
      const result = await send(path, 'POST', body)
      assertCurrent(version)
      if (!result?.access_token) throw new ApiError(401, 'Sign in again to continue.')
      access = result.access_token
    })
  }

  function refresh() {
    if (!refreshing) {
      const version = generation
      refreshing = start('/auth/refresh').catch(error => {
        if (version === generation) clear()
        throw error
      }).finally(() => {
        if (version === generation) refreshing = undefined
      })
    }
    return refreshing
  }

  async function request(path, method = 'GET', body, allowRefresh = true) {
    const version = generation
    if (!access) throw new ApiError(401, 'Sign in again to continue.')
    const original = access

    async function attempt() {
      assertCurrent(version)
      const result = await send(path, method, body, access)
      assertCurrent(version)
      return result
    }

    try {
      // Release the lock before renewing, because refresh takes the same lock.
      return await (path === '/auth/logout-all' ? withCookieLock(attempt) : attempt())
    } catch (error) {
      assertCurrent(version)
      if (error.status !== 401) throw error
      if (!allowRefresh) {
        clear()
        throw error
      }
      // A late 401 may arrive after another request already refreshed.
      if (original === access) await refresh()
      assertCurrent(version)
      return request(path, method, body, false)
    }
  }

  return {
    clear, refresh, request,
    post: (path, body) => send(path, 'POST', body),
    async login(data) {
      clear()
      await start('/auth/login', data)
    },
    async logout(all) {
      if (all) await request('/auth/logout-all', 'POST')
      else await withCookieLock(() => send('/auth/logout', 'POST'))
      clear()
    },
  }
}
