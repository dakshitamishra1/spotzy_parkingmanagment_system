import { StrictMode } from 'react'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import App from './App.jsx'
import { apiRoot } from './api/client.js'

const user = {
  id: 'id', full_name: 'Mina Patel', username: 'mina', role: 'USER',
  email: 'mina@example.com', google_linked: false, has_password: true,
}
const admin = { ...user, role: 'ADMIN' }
const password = 'a test password with spaces'
const success = (data = {}) => Response.json(data)
const deny = (status = 401, detail = 'Invalid credentials') => Response.json({ detail }, { status })
const tokens = () => success({ access_token: 'test-token' })
const handlers = new Map()
const paths = []
const records = path => paths.filter(item => item.path === path)
const field = (label, value) => fireEvent.change(screen.getByLabelText(label), { target: { value } })
const click = name => fireEvent.click(screen.getByRole('button', { name }))
const heading = name => screen.findByRole('heading', { name })

function CurrentPath() {
  const { pathname, hash } = useLocation()
  return <output data-testid="path">{pathname + hash}</output>
}

function mount(path, profile) {
  if (profile) {
    handlers.set('/auth/refresh', tokens)
    handlers.set('/auth/me', () => success(profile))
  }
  render(<StrictMode><MemoryRouter initialEntries={[path]}><App /><CurrentPath /></MemoryRouter></StrictMode>)
}

beforeEach(() => {
  paths.length = 0
  handlers.clear()
  handlers.set('/auth/refresh', () => deny())
  vi.stubGlobal('fetch', vi.fn(async (url, options) => {
    const path = url.slice(apiRoot.length)
    paths.push({ path, ...options, body: options.body && JSON.parse(options.body) })
    return handlers.get(path)?.() ?? deny(500)
  }))
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

test('a guest can sign in with an identifier, toggle visibility and sign out', async () => {
  handlers.set('/auth/login', tokens)
  handlers.set('/auth/me', () => success(user))
  handlers.set('/auth/logout', () => new Response(null, { status: 204 }))
  mount('/')
  await heading('Welcome back')
  expect(screen.getByRole('link', { name: 'Continue with Google' }).href).toBe(apiRoot + '/auth/google')
  field('Email or username', 'mina')
  field('Password', password)
  click('Show password')
  expect(screen.getByLabelText('Password').type).toBe('text')
  click('Sign in')
  await heading('Welcome, Mina')
  expect(records('/auth/login')[0]).toMatchObject({
    body: { identifier: 'mina', password }, credentials: 'include', headers: { 'X-Spotzy-CSRF': '1' },
  })
  expect(records('/auth/me')[0].headers.Authorization).toBe('Bearer test-token')
  expect(localStorage.length + sessionStorage.length).toBe(0)
  click('Sign out')
  await heading('Welcome back')
  expect(records('/auth/logout')).toHaveLength(1)
})

test('invalid credentials do not trigger another refresh', async () => {
  handlers.set('/auth/login', () => deny())
  mount('/login')
  await heading('Welcome back')
  field('Email or username', 'mina')
  field('Password', 'bad')
  click('Sign in')
  expect((await screen.findByRole('alert')).textContent).toBe('Invalid credentials')
  expect(records('/auth/refresh')).toHaveLength(1)
})

test('registration accepts matching 10-character passwords and sends only allowed fields', async () => {
  const password = 'a'.repeat(10)
  handlers.set('/auth/register', () => success({ verification_required: true }))
  handlers.set('/auth/resend-verification', () => success())
  mount('/register')
  await heading('Create account')
  expect(screen.getByLabelText('Password').minLength).toBe(10)
  expect(screen.getByLabelText('Confirm password').minLength).toBe(10)
  field('Full name', user.full_name)
  field('Username', user.username)
  field('Email address', user.email)
  field('Password', password)
  field('Confirm password', password + 'x')
  click('Create account')
  expect((await screen.findByRole('alert')).textContent).toContain('do not match')
  expect(records('/auth/register')).toHaveLength(0)
  field('Confirm password', password)
  click('Create account')
  await heading('Check your email')
  expect(records('/auth/register')[0].body).toEqual({
    full_name: user.full_name, username: 'mina', email: user.email, password,
  })
  click('Resend verification email')
  await screen.findByText(/a new link is on its way/)
  expect(records('/auth/resend-verification')[0].body).toEqual({ email: user.email })
})

test('unverified login leads to resend and includes the email', async () => {
  handlers.set('/auth/login', () => deny(403, 'Email verification required'))
  mount('/login')
  await heading('Welcome back')
  field('Email or username', user.email)
  field('Password', password)
  click('Sign in')
  await heading('Check your email')
  expect(screen.getByLabelText('Email address').value).toBe(user.email)
})

test.each(['verify-email', 'reset-password'])('opening %s erases the fragment without consuming it', async path => {
  const verify = path === 'verify-email'
  const endpoint = '/auth/' + path
  handlers.set(endpoint, () => success())
  mount('/' + path + '#token=one-use')
  await waitFor(() => expect(screen.getByTestId('path').textContent).toBe('/' + path))
  expect(records(endpoint)).toHaveLength(0)
  if (!verify) {
    field('New password', password)
    field('Confirm password', password)
  }
  click(verify ? 'Verify email' : 'Reset password')
  await heading(verify ? 'Email verified' : 'Password reset')
  expect(records(endpoint)[0].body).toEqual(verify ? { token: 'one-use' } : { token: 'one-use', new_password: password })
})

test('forgot password presents a generic message', async () => {
  handlers.set('/auth/forgot-password', () => success())
  mount('/forgot-password')
  field('Email address', user.email)
  click('Send reset link')
  await heading('Check your email')
  expect(records('/auth/forgot-password')[0].body).toEqual({ email: user.email })
})

test.each(['/auth/google/complete', '/', '/admin/dashboard'])('one refresh and a current profile on %s', async path => {
  handlers.set('/admin/dashboard', () => success({ total_users: 12, admins: 1, verified_users: 10 }))
  mount(path, admin)
  await screen.findByText('12')
  expect(records('/admin/dashboard')).toHaveLength(1)
  expect(records('/auth/refresh')).toHaveLength(1)
  expect(records('/auth/me')).toHaveLength(1)
  expect(screen.getByTestId('path').textContent).toBe('/admin/dashboard')
})

test('route guards wait for restoration and never request admin data for a user', async () => {
  const pending = Promise.withResolvers()
  handlers.set('/auth/refresh', () => pending.promise)
  handlers.set('/auth/me', () => success(user))
  mount('/admin/dashboard')
  expect(screen.queryByRole('heading')).toBeNull()
  await act(async () => pending.resolve(tokens()))
  await heading('Welcome, Mina')
  expect(records('/admin/dashboard')).toHaveLength(0)
})

test('server denial reloads the profile and exits the restricted view', async () => {
  handlers.set('/auth/refresh', tokens)
  handlers.set('/auth/me', () => success(records('/auth/me').length === 1 ? admin : user))
  handlers.set('/admin/dashboard', () => deny(403))
  mount('/admin/dashboard')
  await waitFor(() => expect(records('/auth/me').length).toBeGreaterThan(1))
  await heading('Welcome, Mina')
  expect(screen.getByTestId('path').textContent).toBe('/dashboard')
  expect(screen.queryByText('Admin dashboard')).toBeNull()
})

test('auth failure on Google completion shows a safe message without a loop', async () => {
  mount('/auth/google/complete')
  await heading('Welcome back')
  expect(screen.getByRole('alert').textContent).toContain('Google sign-in')
  expect(records('/auth/refresh')).toHaveLength(1)
})

test('password change sends the current password and supports logout-all', async () => {
  handlers.set('/auth/change-password', () => success())
  handlers.set('/auth/logout-all', () => new Response(null, { status: 204 }))
  mount('/settings', user)
  await heading('Account settings')
  field('New password', password)
  field('Confirm password', password)
  fireEvent.change(screen.getAllByLabelText('Current password')[0], { target: { value: 'old' } })
  click('Change password')
  await screen.findByText(/Password changed/)
  expect(records('/auth/change-password')[0].body).toEqual({ current_password: 'old', new_password: password })
  click('Sign out on all devices')
  await heading('Welcome back')
  expect(records('/auth/logout-all')[0].headers.Authorization).toBe('Bearer test-token')
})

test('a Google-only user sets a first password and reloads the profile', async () => {
  handlers.set('/auth/refresh', tokens)
  handlers.set('/auth/me', () => success({ ...user, google_linked: true,
    ...(records('/auth/me').length === 1 ? { has_password: false, username: null } : {}) }))
  handlers.set('/auth/set-password', () => success())
  mount('/settings?google=reauthenticated')
  await heading('Set your first password')
  field('Username', 'mina')
  field('New password', password)
  field('Confirm password', password)
  click('Set password')
  await heading('Change password')
  expect(records('/auth/set-password')[0].body).toEqual({ username: 'mina', new_password: password })
  expect(records('/auth/me')).toHaveLength(2)
})

test('a rejected profile after refresh returns to login without another rotation', async () => {
  handlers.set('/auth/refresh', tokens)
  handlers.set('/auth/me', () => deny())
  mount('/settings')
  await heading('Welcome back')
  expect(records('/auth/refresh')).toHaveLength(1)
  expect(records('/auth/me')).toHaveLength(1)
})

test('an account role change on focus sends a newly promoted user to the admin dashboard', async () => {
  handlers.set('/admin/dashboard', () => success({ total_users: 17, admins: 2, verified_users: 15 }))
  mount('/dashboard', user)
  await heading('Welcome, Mina')
  handlers.set('/auth/me', () => success(admin))
  fireEvent.focus(window)
  await heading('Admin dashboard')
  await screen.findByText('17')
  expect(records('/auth/refresh')).toHaveLength(1)
})

test('another tab can sign out this tab without receiving credentials', async () => {
  let channel
  vi.stubGlobal('BroadcastChannel', class {
    constructor() { channel = this }
    postMessage = vi.fn()
    close() {}
  })
  mount('/auth/google/complete', user)
  await heading('Welcome, Mina')
  expect(channel.postMessage.mock.calls).toEqual([['signed-in']])
  act(() => channel.onmessage({ data: 'signed-out' }))
  await heading('Welcome back')
  expect(records('/auth/logout')).toHaveLength(0)
})

test.each([true, false])('settings starts a protected Google action and rejects an untrusted URL (link %s)', async link => {
  const endpoint = link ? '/auth/google/link' : '/auth/google/reauthenticate'
  handlers.set(endpoint, () => success({ authorization_url: 'https://example.org/untrusted' }))
  mount('/settings', link ? user : { ...user, google_linked: true, has_password: false })
  await heading('Account settings')
  if (link) field('Spotzy password', password)
  click(link ? 'Link Google' : 'Verify with Google')
  expect((await screen.findByRole('alert')).textContent).toContain('Invalid Google')
  const sent = records(endpoint)[0]
  expect(sent.body).toEqual(link ? { current_password: password } : undefined)
  expect(sent.headers).toMatchObject({ Authorization: 'Bearer test-token', 'X-Spotzy-CSRF': '1' })
  expect(sent.credentials).toBe('include')
})

test('local registration goes straight to sign-in without a verification step', async () => {
  handlers.set('/auth/register', () => success({ verification_required: false }))
  handlers.set('/auth/login', tokens)
  handlers.set('/auth/me', () => success(user))
  mount('/register')
  await heading('Create account')
  field('Full name', user.full_name)
  field('Username', user.username)
  field('Email address', user.email)
  field('Password', password)
  field('Confirm password', password)
  click('Create account')
  await heading('Welcome back')
  expect(screen.getByLabelText('Email or username').value).toBe(user.email)
  expect(screen.getByLabelText('Password').value).toBe('')
  field('Password', password)
  click('Sign in')
  await heading('Welcome, Mina')
  expect(screen.queryByText('Verified')).toBeNull()
  expect(records('/auth/resend-verification')).toHaveLength(0)
})

test('an old resend screen returns to sign-in when verification is off', async () => {
  handlers.set('/auth/resend-verification', () => success({ verification_required: false }))
  mount('/verify-email')
  field('Email address', user.email)
  click('Resend verification email')
  await heading('Welcome back')
  expect(screen.getByLabelText('Email or username').value).toBe(user.email)
})
