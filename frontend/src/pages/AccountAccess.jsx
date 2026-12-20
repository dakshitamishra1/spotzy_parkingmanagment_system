import { useEffect, useState } from 'react'
import { Link, Outlet, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { ArrowLeft, Mail, MailCheck, UserRound } from 'lucide-react'
import { Brand, Email, Field, Form, GoogleButton, NewPassword, Notice, Password, Username } from '../components.jsx'
import { useAuth } from '../auth/useAuth.js'

export function AccessLayout() {
  return <main className="access">
    <section className="entry">
      <Brand />
      <div className="entry-inner"><Outlet /></div>
    </section>
    <aside className="poster" aria-hidden="true">
      <div className="parking-art" />
      <div className="caption">
        <p>Parking made <span>simple.</span></p>
        <div>One account for all your parking needs.</div>
      </div>
    </aside>
  </main>
}

function Title({ title, children }) {
  return <header className="title"><h1>{title}</h1><p>{children}</p></header>
}

function Back() {
  return <Link className="back" to="/login"><ArrowLeft size={16} /> Back to sign in</Link>
}

export function Login() {
  const { api } = useAuth()
  const navigate = useNavigate()
  const { state } = useLocation()
  const [params] = useSearchParams()
  const messages = {
    google_link_required: 'Sign in with your password, then link Google in account settings.',
    google_sign_in_failed: 'Google sign-in was unsuccessful. Please try again.',
    google_unavailable: 'Google sign-in is unavailable. Try again later.',
  }
  const error = params.get('error')
  const message = Object.hasOwn(messages, error) ? messages[error] : null
  function onError(err, fields) {
    if (err.status === 403 && err.message === 'Email verification required') {
      const identifier = fields.identifier.trim()
      navigate('/verify-email', { state: { email: identifier.includes('@') ? identifier : '' } })
      return true
    }
  }
  return <>
    <Title title="Welcome back">
      {state?.fromRegistration ? 'Sign in with the details you just entered.' : 'Sign in to your Spotzy account.'}
    </Title>
    <Notice error>{message}</Notice>
    <GoogleButton />
    <Form action="Sign in" submit={api.login} onError={onError}>
      <Field label="Email or username" name="identifier" placeholder="Enter your email or username"
        icon={Mail} autoComplete="username" maxLength={320} defaultValue={state?.identifier} />
      <Password label="Password" name="password" extra={<Link to="/forgot-password">Forgot password?</Link>} />
    </Form>
    <p className="switch">Don’t have an account? <Link to="/register">Create account</Link></p>
  </>
}

export function Register() {
  const { api } = useAuth()
  const navigate = useNavigate()
  async function submit({ new_password, ...fields }) {
    const result = await api.register({ ...fields, password: new_password })
    if (result.verification_required === false) {
      navigate('/login', { replace: true, state: { fromRegistration: true, identifier: fields.email } })
      return
    }
    navigate('/verify-email', { state: { email: fields.email } })
  }
  return <div className="registration">
    <Title title="Create account">Get started with Spotzy.</Title>
    <GoogleButton />
    <Form action="Create account" submit={submit}>
      <div className="pair">
        <Field label="Full name" name="full_name" icon={UserRound} maxLength={120} autoComplete="name" placeholder="Your full name" />
        <Username />
      </div>
      <Email />
      <NewPassword register />
    </Form>
    <p className="switch">Already have an account? <Link to="/login">Sign in</Link></p>
  </div>
}

function useEmailToken() {
  const { hash, pathname } = useLocation()
  const navigate = useNavigate()
  const [token] = useState(() => new URLSearchParams(hash.slice(1)).get('token'))
  useEffect(() => {
    if (hash) navigate(pathname, { replace: true })
  }, [hash, navigate, pathname])
  return token
}

function Success({ title, children }) {
  return <>
    <div className="success-icon"><MailCheck size={26} /></div>
    <Title title={title}>{children}</Title>
    <Link className="button primary" to="/login">Continue to sign in</Link>
  </>
}

export function VerifyEmail() {
  const token = useEmailToken()
  const { state } = useLocation()
  const { api } = useAuth()
  const navigate = useNavigate()
  const [verified, setVerified] = useState(false)
  const [resend, setResend] = useState(!token)
  const [sent, setSent] = useState(false)
  if (verified) return <Success title="Email verified">Your account is ready. Sign in to get started.</Success>
  return <>
    <Title title={resend ? 'Check your email' : 'Verify your email'}>
      {resend ? 'Open the verification link in your inbox to finish signing up. You can request another link below.' :
        'Confirm your email address to finish creating your Spotzy account.'}
    </Title>
    {resend ? <>
      <Notice>{sent && 'If your account needs verification, a new link is on its way.'}</Notice>
      <Form action="Resend verification email" submit={async ({ email }) => {
        const result = await api.resend(email)
        if (result.verification_required === false) {
          navigate('/login', { replace: true, state: { identifier: email } })
          return
        }
        setSent(true)
      }}><Email defaultValue={state?.email} /></Form>
    </> : <>
      <Form action="Verify email" submit={async () => {
        await api.verify(token)
        setVerified(true)
      }} />
      <button type="button" className="text-action" onClick={() => setResend(true)}>Request a new link</button>
    </>}
    <Back />
  </>
}

export function ForgotPassword() {
  const { api } = useAuth()
  const [sent, setSent] = useState(false)
  if (sent) return <Success title="Check your email">If your account has a verified email and a password, you’ll receive a reset link. Google-only accounts can sign in with Google.</Success>
  return <>
    <Title title="Forgot password?">Enter your email and we’ll send you a link to reset your password.</Title>
    <Form action="Send reset link" submit={async ({ email }) => {
      await api.forgot(email)
      setSent(true)
    }}><Email /></Form>
    <Back />
  </>
}

export function ResetPassword() {
  const token = useEmailToken()
  const { api } = useAuth()
  const [done, setDone] = useState(false)
  if (done) return <Success title="Password reset">Sign in again with your new password.</Success>
  return <>
    <Title title="Reset password">{token ? 'Choose a new password for your account.' : 'Open the link from your email or request a new one.'}</Title>
    {token && <Form action="Reset password" submit={async ({ new_password }) => {
      await api.reset(token, new_password)
      setDone(true)
    }}><NewPassword /></Form>}
    <p className="switch"><Link to="/forgot-password">Request a new link</Link></p>
    <Back />
  </>
}
