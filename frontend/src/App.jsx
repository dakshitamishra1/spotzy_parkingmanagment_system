import { Navigate, Outlet, Route, Routes } from 'react-router-dom'
import { LoaderCircle } from 'lucide-react'
import AuthProvider from './auth/AuthProvider.jsx'
import { dashboard, useAuth } from './auth/useAuth.js'
import { AccessLayout, ForgotPassword, Login, Register, ResetPassword, VerifyEmail } from './pages/AccountAccess.jsx'
import { AccountSettings, AdminDashboard, Dashboard, Workspace } from './pages/Dashboards.jsx'

function Loading() {
  return <div className="loading" role="status"><LoaderCircle className="spin" /> Checking your session…</div>
}

function ProtectedRoute() {
  const { user, loading } = useAuth()
  if (loading) return <Loading />
  return user ? <Outlet /> : <Navigate to="/login" replace />
}

function AdminRoute() {
  const { user, loading } = useAuth()
  if (loading) return <Loading />
  return user?.role === 'ADMIN' ? <Outlet /> : <Navigate to="/dashboard" replace />
}

function GuestRoute() {
  const { user, loading } = useAuth()
  if (loading) return <Loading />
  return user ? <Navigate to={dashboard(user)} replace /> : <Outlet />
}

function Home({ google = false }) {
  const { user, loading } = useAuth()
  if (loading) return <Loading />
  const login = google ? '/login?error=google_sign_in_failed' : '/login'
  return <Navigate to={user ? dashboard(user) : login} replace />
}

export default function App() {
  return <AuthProvider>
    <Routes>
      <Route element={<AccessLayout />}>
        <Route element={<GuestRoute />}>
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
        </Route>
        <Route path="/verify-email" element={<VerifyEmail />} />
        <Route path="/forgot-password" element={<ForgotPassword />} />
        <Route path="/reset-password" element={<ResetPassword />} />
      </Route>
      <Route path="/auth/google/complete" element={<Home google />} />
      <Route element={<ProtectedRoute />}>
        <Route element={<Workspace />}>
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/settings" element={<AccountSettings />} />
          <Route element={<AdminRoute />}>
            <Route path="/admin/dashboard" element={<AdminDashboard />} />
          </Route>
        </Route>
      </Route>
      <Route path="*" element={<Home />} />
    </Routes>
  </AuthProvider>
}
