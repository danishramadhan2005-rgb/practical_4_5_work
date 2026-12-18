import type { ReactNode } from 'react'
import { Link, Navigate, Route, Routes } from 'react-router-dom'
import { useAuth } from './auth'
import Admin from './pages/Admin'
import Login from './pages/Login'
import Register from './pages/Register'
import Security from './pages/Security'
import Transfers from './pages/Transfers'
import VerifyEmail from './pages/VerifyEmail'

function Protected({ children, admin }: { children: ReactNode; admin?: boolean }) {
  const { me, loading } = useAuth()
  if (loading) return <main>Загрузка…</main>
  if (!me) return <Navigate to="/login" replace />
  if (admin && me.role !== 'admin') return <Navigate to="/" replace />
  return <>{children}</>
}

export default function App() {
  const { me, logout } = useAuth()
  return (
    <>
      <nav>
        <span className="brand">FraudGuard</span>
        {me ? (
          <>
            <Link to="/">Переводы</Link>
            <Link to="/security">Безопасность</Link>
            {me.role === 'admin' && <Link to="/admin">Панель аналитика</Link>}
            <span className="spacer" />
            <span style={{ color: '#9ca3af', fontSize: 13 }}>{me.email}</span>
            <button onClick={() => void logout()}>Выйти</button>
          </>
        ) : (
          <>
            <Link to="/login">Вход</Link>
            <Link to="/register">Регистрация</Link>
          </>
        )}
      </nav>
      <main>
        <Routes>
          <Route path="/register" element={<Register />} />
          <Route path="/verify-email" element={<VerifyEmail />} />
          <Route path="/login" element={<Login />} />
          <Route path="/" element={<Protected><Transfers /></Protected>} />
          <Route path="/security" element={<Protected><Security /></Protected>} />
          <Route path="/admin" element={<Protected admin><Admin /></Protected>} />
        </Routes>
      </main>
    </>
  )
}
