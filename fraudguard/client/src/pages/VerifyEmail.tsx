import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api'

export default function VerifyEmail() {
  const [params] = useSearchParams()
  const [state, setState] = useState<'wait' | 'ok' | 'error'>('wait')
  const started = useRef(false)

  useEffect(() => {
    // StrictMode запускает эффект дважды; токен одноразовый, поэтому второй запрос нужно не отправлять
    if (started.current) return
    started.current = true
    api('/auth/verify-email', 'POST', { token: params.get('token') ?? '' })
      .then(() => setState('ok'))
      .catch(() => setState('error'))
  }, [params])

  return (
    <div className="card narrow">
      <h1>Подтверждение адреса</h1>
      {state === 'wait' && <p>Проверяем ссылку…</p>}
      {state === 'ok' && <div className="msg ok">Адрес подтверждён. <Link to="/login">Войти</Link></div>}
      {state === 'error' && <div className="msg error">Ссылка недействительна или уже использована.</div>}
    </div>
  )
}
