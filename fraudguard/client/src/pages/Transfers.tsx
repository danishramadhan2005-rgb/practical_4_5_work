import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { api, ApiError } from '../api'
import { useAuth } from '../auth'
import type { Risk, TransferRow } from '../types'

interface TransferReply { id: number; status: string; risk: Risk; next?: string; frozen?: boolean }

export default function Transfers() {
  const { me, refresh } = useAuth()
  const [recipient, setRecipient] = useState('')
  const [amount, setAmount] = useState('')
  const [rows, setRows] = useState<TransferRow[]>([])
  const [msg, setMsg] = useState<{ kind: 'ok' | 'warn' | 'error'; text: string; risk?: Risk } | null>(null)
  const [pending, setPending] = useState<number | null>(null)
  const [code, setCode] = useState('')

  const load = useCallback(async () => { setRows(await api<TransferRow[]>('/transfers')) }, [])
  useEffect(() => { void load() }, [load])

  async function submit(e: FormEvent) {
    e.preventDefault()
    setMsg(null); setPending(null)
    try {
      const r = await api<TransferReply>('/transfers', 'POST', { recipient, amount: Number(amount) })
      if (r.status === 'completed') setMsg({ kind: 'ok', text: 'Перевод выполнен', risk: r.risk })
      else if (r.next === 'confirm_totp') { setPending(r.id); setMsg({ kind: 'warn', text: 'Операция подозрительна. Введите код из приложения-аутентификатора.', risk: r.risk }) }
      else setMsg({ kind: 'warn', text: 'Операция отправлена на проверку аналитику.', risk: r.risk })
    } catch (err) {
      const e2 = err as ApiError
      setMsg({ kind: 'error', text: e2.status === 403 && e2.data.status === 'blocked'
        ? `Операция заблокирована системой защиты от мошенничества${e2.data.frozen ? '. Учётная запись заморожена.' : '.'}`
        : e2.message, risk: e2.data.risk as Risk | undefined })
    }
    await refresh(); await load()
  }

  async function confirm(e: FormEvent) {
    e.preventDefault()
    try {
      await api(`/transfers/${pending}/confirm`, 'POST', { code })
      setMsg({ kind: 'ok', text: 'Перевод подтверждён и выполнен' }); setPending(null); setCode('')
    } catch (err) { setMsg({ kind: 'error', text: (err as ApiError).message }) }
    await refresh(); await load()
  }

  return (
    <>
      <div className="card">
        <div>Баланс</div>
        <div className="balance">{me?.balance.toLocaleString('ru-RU')} ₽</div>
      </div>
      <div className="card">
        <h2>Новый перевод</h2>
        <form onSubmit={submit}>
          <label>Номер карты получателя (16 цифр)</label>
          <input value={recipient} onChange={(e) => setRecipient(e.target.value)} maxLength={16} required />
          <label>Сумма, ₽</label>
          <input type="number" min="1" step="0.01" value={amount} onChange={(e) => setAmount(e.target.value)} required />
          <button className="primary" type="submit">Перевести</button>
        </form>
        {msg && (
          <div className={`msg ${msg.kind}`}>
            {msg.text}
            {msg.risk && (
              <div>Оценка риска: <b>{msg.risk.score}</b>
                <ul className="reasons">{msg.risk.reasons.map((r) => <li key={r.rule}>{r.rule} +{r.points}: {r.description}</li>)}</ul>
              </div>
            )}
          </div>
        )}
        {pending && (
          <form onSubmit={confirm}>
            <label>Код подтверждения</label>
            <input inputMode="numeric" maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} required />
            <button className="primary" type="submit">Подтвердить</button>
          </form>
        )}
      </div>
      <div className="card">
        <h2>История</h2>
        <table>
          <thead><tr><th>№</th><th>Получатель</th><th>Сумма</th><th>Статус</th><th>Риск</th></tr></thead>
          <tbody>
            {rows.map((t) => (
              <tr key={t.id}>
                <td>{t.id}</td><td>{t.recipient}</td><td>{Number(t.amount).toLocaleString('ru-RU')} ₽</td>
                <td><span className={`badge ${t.status}`}>{t.status}</span></td><td>{t.riskScore ?? '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}
