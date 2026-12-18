import { useState, type FormEvent } from 'react'
import { api, ApiError } from '../api'

export default function Register() {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [msg, setMsg] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setMsg(null)
    try {
      const r = await api<{ message: string }>('/auth/register', 'POST', { email, password })
      setMsg({ kind: 'ok', text: r.message })
    } catch (err) {
      const e2 = err as ApiError
      const issues = e2.data?.issues as Record<string, string[]> | undefined
      const detail = issues ? Object.values(issues).flat().join('; ') : ''
      setMsg({ kind: 'error', text: `${e2.message}${detail ? ': ' + detail : ''}` })
    }
  }

  return (
    <div className="card narrow">
      <h1>Регистрация</h1>
      <form onSubmit={submit}>
        <label>Email</label>
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        <label>Пароль (от 10 символов, буквы разного регистра, цифра, спецсимвол)</label>
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        <button className="primary" type="submit">Зарегистрироваться</button>
      </form>
      {msg && <div className={`msg ${msg.kind}`}>{msg.text}</div>}
    </div>
  )
}
