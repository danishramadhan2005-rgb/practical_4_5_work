import QRCode from 'qrcode'
import { useState, type FormEvent } from 'react'
import { api, ApiError } from '../api'
import { useAuth } from '../auth'

export default function Security() {
  const { me, refresh } = useAuth()
  const [qr, setQr] = useState('')
  const [secret, setSecret] = useState('')
  const [code, setCode] = useState('')
  const [msg, setMsg] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null)

  async function setup() {
    setMsg(null)
    try {
      const r = await api<{ otpauthUri: string; secret: string }>('/2fa/setup', 'POST')
      setSecret(r.secret)
      setQr(await QRCode.toDataURL(r.otpauthUri, { width: 220 }))
    } catch (err) { setMsg({ kind: 'error', text: (err as ApiError).message }) }
  }

  async function enable(e: FormEvent) {
    e.preventDefault()
    try {
      await api('/2fa/enable', 'POST', { code })
      setMsg({ kind: 'ok', text: 'Двухфакторная аутентификация включена' })
      setQr('')
      await refresh()
    } catch (err) { setMsg({ kind: 'error', text: (err as ApiError).message }) }
  }

  return (
    <div className="card narrow">
      <h1>Безопасность</h1>
      <p>Двухфакторная аутентификация: <b>{me?.totpEnabled ? 'включена' : 'выключена'}</b></p>
      {!me?.totpEnabled && !qr && <button className="primary" onClick={() => void setup()}>Настроить 2FA</button>}
      {qr && (
        <form onSubmit={enable}>
          <p>Отсканируйте QR-код в приложении-аутентификаторе и введите полученный код.</p>
          <img src={qr} alt="QR-код для 2FA" />
          <p style={{ fontSize: 12, wordBreak: 'break-all' }}>Ключ вручную: {secret}</p>
          <label>Код из приложения</label>
          <input inputMode="numeric" maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} required />
          <button className="primary" type="submit">Включить</button>
        </form>
      )}
      {msg && <div className={`msg ${msg.kind}`}>{msg.text}</div>}
    </div>
  )
}
