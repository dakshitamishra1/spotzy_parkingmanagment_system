import { createContext, useContext } from 'react'

export const AuthContext = createContext(null)
export const useAuth = () => useContext(AuthContext)
export const dashboard = user => user?.role === 'ADMIN' ? '/admin/dashboard' : '/dashboard'
