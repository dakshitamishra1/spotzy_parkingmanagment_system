import { readFile } from 'node:fs/promises'
import { env } from 'node:process'
import { CookieJar } from 'jsdom'
import { StrictMode } from 'react'
import { MemoryRouter } from 'react-router-dom'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import App from '../src/App.jsx'
import { apiRoot } from '../src/api/client.js'

const origin = 'http://localhost:5173'
const http = globalThis.fetch
const password = 'Original driver password'
const email = 'integration_driver@example.com'
const username = 'integration_driver'
const heading = name => screen.findByRole('heading', { name }, { timeout: 5000 })
const click = name => fireEvent.click(screen.getByRole('button', { name }))
const fill = (label, value) => fireEvent.change(screen.getByLabelText(label), { target: { value } })

// Node's HTTP client does not provide browser cookies or an Origin header.
// Forward the real requests and let jsdom handle Set-Cookie scope and expiry.
beforeEach(() => {
  expect(env.SPOTZY_TEST_INBOX).toBeTruthy()
  expect(apiRoot).toBe(env.VITE_API_ORIGIN + '/api/v1')
  expect(apiRoot).toMatch(/^http:\/\/localhost:\d+\/api\/v1$/)
  const cookies = new CookieJar()
  vi.stubGlobal('fetch', async (url, options) => {
    expect(url.startsWith(apiRoot + '/')).toBe(true)
    expect(options.credentials).toBe('include')
    const headers = new Headers(options.headers)
    headers.set('Origin', origin)
    const cookie = cookies.getCookieStringSync(url)
    if (cookie) headers.set('Cookie', cookie)
    const response = await http(url, { ...options, headers })
    expect(response.headers.get('access-control-allow-origin')).toBe(origin)
    expect(response.headers.get('access-control-allow-credentials')).toBe('true')
    for (const value of response.headers.getSetCookie()) cookies.setCookieSync(value, url)
    return response
  })
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

function open(path) {
  cleanup()
  render(<StrictMode><MemoryRouter initialEntries={[path]}><App /></MemoryRouter></StrictMode>)
}

async function openMail(type) {
  const link = await waitFor(() => readFile(env.SPOTZY_TEST_INBOX + '/' + type, 'utf8'), { timeout: 4000 })
  open(link)
}

function choosePassword(value) {
  fill('New password', value)
  fill('Confirm password', value)
}

async function login(identifier, value, destination) {
  await heading('Welcome back')
  fill('Email or username', identifier)
  fill('Password', value)
  click('Sign in')
  await heading(destination)
}

test('register, verify, reload, change, recover and sign out everywhere', async () => {
  open('/register')
  await heading('Create account')
  fill('Full name', 'Integration Driver')
  fill('Username', username)
  fill('Email address', email)
  fill('Password', password)
  fill('Confirm password', password)
  click('Create account')
  await heading('Check your email')
  await openMail('verify-email')
  click('Verify email')
  await heading('Email verified')
  fireEvent.click(screen.getByRole('link', { name: 'Continue to sign in' }))
  await login(username, password, 'Welcome, Integration')
  open('/settings')
  await heading('Account settings')
  fill('Current password', password)
  choosePassword('Changed driver password')
  click('Change password')
  await screen.findByText(/Password changed/, {}, { timeout: 5000 })
  click('Sign out')
  await heading('Welcome back')
  fireEvent.click(screen.getByRole('link', { name: 'Forgot password?' }))
  fill('Email address', email)
  click('Send reset link')
  await heading('Check your email')
  await openMail('reset-password')
  choosePassword('Recovered driver password')
  click('Reset password')
  await heading('Password reset')
  fireEvent.click(screen.getByRole('link', { name: 'Continue to sign in' }))
  await login(email, 'Recovered driver password', 'Welcome, Integration')
  fireEvent.click(screen.getByRole('link', { name: 'Settings' }))
  click('Sign out on all devices')
  await heading('Welcome back')
  open('/dashboard')
  await heading('Welcome back')
})

test('Google registration and returning sign-in both complete through the callback', async () => {
  open('/login')
  const options = { credentials: 'include', redirect: 'manual' }
  for (let i = 0; i < 2; i++) {
    await heading('Welcome back')
    const start = await fetch(screen.getByRole('link', { name: 'Continue with Google' }).href, options)
    expect(start.status).toBe(302)
    const google = new URL(start.headers.get('location'))
    expect(google.origin).toBe('https://accounts.google.com')
    // Simulate consent. The API exchanges the code with the local RSA provider.
    const callback = new URL(google.searchParams.get('redirect_uri'))
    callback.searchParams.set('state', google.searchParams.get('state'))
    callback.searchParams.set('code', 'test-code')
    const finish = await fetch(callback.href, options)
    expect(finish.status).toBe(303)
    expect(finish.headers.get('location')).toBe(origin + '/auth/google/complete')
    open(new URL(finish.headers.get('location')).pathname)
    await heading('Welcome, Test')
    expect(screen.getByText('Connected')).toBeTruthy()
    click('Sign out')
  }
  await heading('Welcome back')
})

test('a provisioned admin reaches live account counts', async () => {
  open('/')
  await login('integration_admin', 'Integration admin password', 'Admin dashboard')
  await heading('Total accounts')
  await heading('Administrators')
  click('Sign out')
  await heading('Welcome back')
})
