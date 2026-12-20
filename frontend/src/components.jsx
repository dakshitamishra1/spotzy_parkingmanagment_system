import { useId, useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowRight, Eye, EyeOff, LoaderCircle, LockKeyhole, Mail, UserRound } from 'lucide-react'
import { googleSignIn } from './api/authApi.js'
import mark from './brand.svg'

export function Brand() {
  return <Link className="brand" to="/"><img alt="" src={mark} />Spotzy</Link>
}

export function GoogleButton() {
  return <>
    <a className="button secondary" href={googleSignIn}>
      <svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true">
        <path fill="#4285F4" d="M23.5 12.3c0-.84-.08-1.66-.22-2.44H12v4.62h6.44a5.5 5.5 0 0 1-2.39 3.57v3h3.87c2.27-2.1 3.58-5.18 3.58-8.75Z"/>
        <path fill="#34A853" d="M12 24c3.24 0 5.96-1.07 7.92-2.95l-3.87-3a7.1 7.1 0 0 1-4.05 1.14c-3.12 0-5.77-2.1-6.72-4.95H1.3v3.1A12 12 0 0 0 12 24Z"/>
        <path fill="#FBBC05" d="M5.28 14.24a7.2 7.2 0 0 1 0-4.48v-3.1H1.3a12 12 0 0 0 0 10.68Z"/>
        <path fill="#EA4335" d="M12 4.8c1.77 0 3.35.61 4.6 1.81l3.44-3.44A11.54 11.54 0 0 0 12 0 12 12 0 0 0 1.3 6.66l3.98 3.1C6.23 6.9 8.88 4.8 12 4.8Z"/>
      </svg>
      Continue with Google
    </a>
    <div className="divider">or</div>
  </>
}

export function Field({ label, type = 'text', icon: Icon = UserRound, extra, hint, ...props }) {
  const id = useId()
  const [visible, setVisible] = useState(false)
  const Toggle = visible ? EyeOff : Eye
  return <div className="field">
    <div className="field-top"><label htmlFor={id}>{label}</label>{extra}</div>
    <div className="control">
      <Icon size={19} aria-hidden="true" />
      <input id={id} type={visible ? 'text' : type} required aria-describedby={hint ? id + '-hint' : undefined} {...props} />
      {type === 'password' && <button className="icon-button" type="button" onClick={() => setVisible(!visible)}
        aria-label={(visible ? 'Hide ' : 'Show ') + label.toLowerCase()}><Toggle size={19} /></button>}
    </div>
    {hint && <small id={id + '-hint'}>{hint}</small>}
  </div>
}

export function Email({ defaultValue }) {
  return <Field label="Email address" name="email" type="email" icon={Mail} maxLength={320}
    defaultValue={defaultValue} placeholder="you@example.com" autoComplete="email" />
}

export function Username() {
  return <Field label="Username" name="username" placeholder="Choose a username" autoComplete="username"
    minLength={3} maxLength={32} pattern="[a-zA-Z0-9_.\-]{3,32}"
    title="Use 3 to 32 letters, digits, dots, underscores or hyphens" />
}

export function Password({ name = 'current_password', label = 'Current password', ...props }) {
  return <Field icon={LockKeyhole} label={label} name={name} type="password" maxLength={128}
    autoComplete="current-password" placeholder="Enter your password" {...props} />
}

const MIN_PASSWORD_LENGTH = 10

export function NewPassword({ register = false }) {
  return <>
    <Password label={register ? 'Password' : 'New password'} name="new_password" autoComplete="new-password"
      minLength={MIN_PASSWORD_LENGTH} placeholder={`At least ${MIN_PASSWORD_LENGTH} characters`} />
    <Password label="Confirm password" name="confirm" autoComplete="new-password"
      minLength={MIN_PASSWORD_LENGTH} placeholder="Repeat your password" />
  </>
}

export function Notice({ children, error = false }) {
  return children ? <p className={error ? 'notice error' : 'notice'} role={error ? 'alert' : 'status'}>{children}</p> : null
}

export function Form({ submit, action, children, onError, className = '' }) {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function handleSubmit(event) {
    event.preventDefault()
    if (busy) return
    const form = event.currentTarget
    const fields = Object.fromEntries(new FormData(form))
    setError('')
    setBusy(true)
    try {
      if (fields.new_password !== undefined) {
        const password = fields.new_password
        if (!password.trim() || [...password].length < MIN_PASSWORD_LENGTH || [...password].length > 128) {
          throw new Error(`Use ${MIN_PASSWORD_LENGTH} to 128 characters for your password, including at least one non-space character.`)
        }
        if (password !== fields.confirm) throw new Error('Passwords do not match.')
        delete fields.confirm
      }
      await submit(fields)
      form.reset()
    } catch (err) {
      if (!onError?.(err, fields)) setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return <form className={className} onSubmit={handleSubmit} aria-busy={busy}>
    {children}
    <Notice error>{error}</Notice>
    <button type="submit" className="button primary" disabled={busy}>
      {action} {busy ? <LoaderCircle size={18} className="spin" /> : <ArrowRight size={18} />}
    </button>
  </form>
}
