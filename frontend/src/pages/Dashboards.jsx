import { useEffect, useState } from 'react'
import { Link, Navigate, NavLink, Outlet, useNavigate, useSearchParams } from 'react-router-dom'
import { ArrowRight, LayoutDashboard, LogOut, Settings, Shield, ShieldCheck, UserCheck, Users } from 'lucide-react'
import { Brand, Form, NewPassword, Notice, Password, Username } from '../components.jsx'
import { useAuth, dashboard } from '../auth/useAuth.js'

function SignOut({ all = false }) {
  const { api } = useAuth()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function logout() {
    setBusy(true)
    try {
      await api.logout(all)
    } catch (err) {
      setError(err.message)
      setBusy(false)
    }
  }
  return <div>
    <button type="button" className="sign-out" disabled={busy} onClick={logout}>
      <LogOut size={17} />{all ? 'Sign out on all devices' : 'Sign out'}
    </button>
    <Notice error>{error}</Notice>
  </div>
}

export function Workspace() {
  const { user } = useAuth()
  return <div className="workspace">
    <header className="topbar"><div>
      <Brand />
      <nav aria-label="Account">
        <NavLink to={dashboard(user)}><LayoutDashboard size={17} />Dashboard</NavLink>
        <NavLink to="/settings"><Settings size={17} />Settings</NavLink>
      </nav>
      <SignOut />
    </div></header>
    <main className="workspace-body"><Outlet /></main>
  </div>
}

function Profile() {
  const { user } = useAuth()
  return <section className="panel">
    <div className="identity">
      <div className="avatar">{Array.from(user.full_name)[0].toUpperCase()}</div>
      <div><h2>{user.full_name}</h2><p>{user.email}</p></div>
    </div>
    <dl>
      <div><dt>Username</dt><dd>{user.username || 'Not set'}</dd></div>
      <div><dt>Account type</dt><dd>{user.role === 'ADMIN' ? 'Administrator' : 'User'}</dd></div>
    </dl>
  </section>
}

function Methods() {
  const { user } = useAuth()
  return <dl>
    <div><dt>Password</dt><dd>{user.has_password ? 'Enabled' : 'Not set'}</dd></div>
    <div><dt>Google</dt><dd>{user.google_linked ? 'Connected' : 'Not connected'}</dd></div>
  </dl>
}

export function Dashboard() {
  const { user } = useAuth()
  if (user.role === 'ADMIN') return <Navigate to={dashboard(user)} replace />
  return <>
    <div className="welcome">
      <div><p className="eyebrow">Your dashboard</p><h1>Welcome, {user.full_name.split(' ')[0]}</h1></div>
    </div>
    <div className="panels">
      <Profile />
      <section className="panel">
        <h2>Sign-in methods</h2>
        <Methods />
        <Link className="inline-link" to="/settings">Manage account <ArrowRight size={16} /></Link>
      </section>
    </div>
  </>
}

export function AdminDashboard() {
  const { api } = useAuth()
  const navigate = useNavigate()
  const [summary, setSummary] = useState(null)
  const [error, setError] = useState('')
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let active = true
    api.admin().then(data => {
      if (active) setSummary(data)
    }).catch(err => {
      if (!active) return
      if (err.status === 403) {
        // The role guard redirects a demoted user. Leave the page even if the
        // profile still says ADMIN while the dashboard API denies permission.
        if (api.getUser()?.role === 'ADMIN') navigate('/settings', { replace: true })
      } else setError(err.message)
    })
    return () => { active = false }
  }, [api, attempt, navigate])

  return <>
    <p className="eyebrow">Administration</p>
    <h1>Admin dashboard</h1>
    {error ? <>
      <Notice error>{error}</Notice>
      <button className="text-action" onClick={() => { setError(''); setAttempt(attempt + 1) }}>Try again</button>
    </> : !summary ? <p role="status">Loading accounts…</p> : <div className="stats">
      {[[Users, 'Total accounts', summary.total_users], [UserCheck, 'Verified accounts', summary.verified_users],
        [Shield, 'Administrators', summary.admins]].map(([Icon, label, value]) =>
        <section className="panel" key={label}><Icon /><h2>{label}</h2><strong>{value}</strong></section>)}
    </div>}
    <Link className="inline-link" to="/settings">Manage my account <ArrowRight size={16} /></Link>
  </>
}

export function AccountSettings() {
  const { user, api } = useAuth()
  const [params, setParams] = useSearchParams()
  const [message, setMessage] = useState('')
  const first = !user.has_password
  const confirmed = first && params.get('google') === 'reauthenticated'
  const failed = params.has('error')

  async function updatePassword(fields) {
    await api.password(first, fields)
    setParams({}, { replace: true })
    setMessage(first ? 'Password added. You can now sign in with either method.' :
      'Password changed. Other devices will need to sign in again.')
  }

  return <>
    <h1>Account settings</h1>
    <Notice error={failed}>{failed ? 'Google verification failed. Start again and choose the correct account.' :
      message || (user.google_linked && params.get('google') === 'linked' && 'Google account connected.')}</Notice>
    <div className="panels">
      <div className="stack">
        <Profile />
        <section className="panel"><h2>Sessions</h2><p>End your sessions on this device and every other device.</p><SignOut all /></section>
      </div>
      <section className="panel">
        <h2><ShieldCheck size={22} /> Sign-in methods</h2>
        <Methods />
        {first && !confirmed ? <>
          <p>Verify your Google account to add a password.</p>
          <Form action="Verify with Google" submit={() => api.beginGoogle(false)} />
        </> : <>
          <h3>{first ? 'Set your first password' : 'Change password'}</h3>
          <Form key={first ? 'setup' : 'change'} action={first ? 'Set password' : 'Change password'}
            submit={updatePassword} onError={err => {
              if (first && [400, 403, 409].includes(err.status)) {
                setParams({}, { replace: true })
                setMessage(err.message + '. Verify with Google again to retry.')
              }
            }}>
            {first ? !user.username && <Username /> : <Password />}
            <NewPassword />
          </Form>
        </>}
        {!user.google_linked && <div className="link-google">
          <h3>Link Google</h3>
          <p>Confirm your password to add Google as another way to sign in.</p>
          <Form action="Link Google" submit={({ current_password }) => api.beginGoogle(true, current_password)}>
            <Password label="Spotzy password" />
          </Form>
        </div>}
      </section>
    </div>
  </>
}
