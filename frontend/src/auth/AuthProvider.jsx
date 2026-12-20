import { useEffect, useState, useSyncExternalStore } from 'react'
import { useLocation } from 'react-router-dom'
import { createAuthApi } from '../api/authApi.js'
import { AuthContext } from './useAuth.js'

export default function AuthProvider({ children }) {
  const { pathname } = useLocation()
  const [google] = useState(pathname === '/auth/google/complete')
  const [api] = useState(createAuthApi)
  const user = useSyncExternalStore(api.subscribe, api.getUser)
  useEffect(() => api.connect(google), [api, google])
  return (
    <AuthContext.Provider value={{ api, user, loading: user === undefined }}>
      {children}
    </AuthContext.Provider>
  )
}
