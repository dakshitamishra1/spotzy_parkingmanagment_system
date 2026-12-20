import { apiRoot, createClient } from './client.js'

export const googleSignIn = apiRoot + '/auth/google'

export function createAuthApi() {
  const listeners = new Set()
  let user // undefined during startup, null for a signed-out browser
  let channel
  let restoring
  let profileRequest
  let adminRequest
  let revision = 0

  function publish(next) {
    user = next
    listeners.forEach(listener => listener())
  }

  const client = createClient(() => {
    revision++
    profileRequest = undefined
    adminRequest = undefined
    restoring = undefined
    publish(null)
  })

  function profile(allowRefresh = true) {
    if (!profileRequest) {
      const current = revision
      profileRequest = client.request('/auth/me', 'GET', undefined, allowRefresh).then(next => {
        if (current === revision) publish(next)
        return next
      }).finally(() => {
        if (current === revision) profileRequest = undefined
      })
    }
    return profileRequest
  }

  function restore(google = false) {
    if (!restoring) {
      const current = revision
      restoring = client.refresh().then(() => {
        if (current === revision) return profile(false)
      }).then(() => {
        if (google && current === revision) channel?.postMessage('signed-in')
      }).catch(() => {
        if (current === revision) client.clear()
      }).finally(() => { if (current === revision) restoring = undefined })
    }
    return restoring
  }

  function connect(google) {
    if (typeof BroadcastChannel !== 'undefined') {
      channel = new BroadcastChannel('spotzy-auth')
      channel.onmessage = ({ data }) => {
        if (data === 'signed-out') client.clear()
        if (data === 'signed-in') {
          client.clear()
          publish(undefined)
          restore()
        }
      }
    }
    if (user === undefined) restore(google)
    function checkProfile() {
      if (user && !document.hidden) profile().catch(() => {})
    }
    window.addEventListener('focus', checkProfile)
    return () => {
      window.removeEventListener('focus', checkProfile)
      channel?.close()
      channel = undefined
    }
  }

  return {
    connect,
    subscribe(listener) {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    getUser: () => user,
    profile,
    async login(data) {
      await client.login(data)
      await profile(false)
      channel?.postMessage('signed-in')
    },
    async logout(all = false) {
      await client.logout(all)
      channel?.postMessage('signed-out')
    },
    register: data => client.post('/auth/register', data),
    verify: token => client.post('/auth/verify-email', { token }),
    resend: email => client.post('/auth/resend-verification', { email }),
    forgot: email => client.post('/auth/forgot-password', { email }),
    async reset(token, new_password) {
      await client.post('/auth/reset-password', { token, new_password })
      client.clear()
      channel?.postMessage('signed-out')
    },
    async beginGoogle(link, current_password) {
      const path = link ? '/auth/google/link' : '/auth/google/reauthenticate'
      const data = await client.request(path, 'POST', link ? { current_password } : undefined)
      const url = new URL(data.authorization_url)
      if (url.origin !== 'https://accounts.google.com') throw new Error('Invalid Google sign-in address.')
      window.location.assign(url.href)
    },
    async password(first, data) {
      await client.request(first ? '/auth/set-password' : '/auth/change-password', 'POST', data)
      if (first) await profile()
    },
    admin() {
      if (!adminRequest) {
        const current = revision
        adminRequest = client.request('/admin/dashboard').catch(async error => {
          if (current === revision && error.status === 403) {
            try {
              await profile()
            } catch {
              if (current === revision) client.clear()
            }
          }
          throw error
        }).finally(() => {
          if (current === revision) adminRequest = undefined
        })
      }
      return adminRequest
    },
  }
}
