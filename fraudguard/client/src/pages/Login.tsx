import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, ApiError } from '../api'
import { useAuth } from '../auth'

export default function Login() {
  const nav = useNavigate()
  const { refresh } = useAuth()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [mfaToken, setMfaToken] = useState<string | null>(null)
  const [error, setError] = useState('')

  async function finish() { await refresh(); nav('/') }

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError('')
    try {
      if (!mfaToken) {
        const r = await api<{ mfaRequired?: boolean; mfaToken?: string }>('/auth/login', 'POST', { email, password })
        if (r.mfaRequired && r.mfaToken) setMfaToken(r.mfaToken)
        else await finish()
      } else {
        await api('/auth/login/totp', 'POST', { mfaToken, code })
        await finish()
      }
    } catch (err) {
      setError((err as ApiError).message)
    }
  }

  return (
    <div className="card narrow">
      <h1>Вход</h1>
      <form onSubmit={submit}>
        {!mfaToken ? (
          <>
            <label>Email</label>
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
            <label>Пароль</label>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </>
        ) : (
          <>
            <label>Код из приложения-аутентификатора</label>
            <input inputMode="numeric" maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} autoFocus required />
          </>
        )}
        <button className="primary" type="submit">{mfaToken ? 'Подтвердить' : 'Войти'}</button>
      </form>
      {error && <div className="msg error">{error}</div>}
    </div>
  )
}
