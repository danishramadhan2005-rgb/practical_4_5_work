import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'

interface Stats { users: number; transfers: Record<string, number>; events24h: Record<string, number>; frozenUsers: number; blockedIps: number }
interface Ev { id: number; type: string; severity: string; email: string | null; ip: string | null; createdAt: string }
interface Tr { id: number; email: string; recipient: string; amount: string; status: string; riskScore: number; reasons: { rule: string; points: number }[] }
interface Us { id: number; email: string; status: string; balance: string }
interface Ip { ip: string; reason: string; ttlSec: number }

export default function Admin() {
  const [stats, setStats] = useState<Stats | null>(null)
  const [events, setEvents] = useState<Ev[]>([])
  const [queue, setQueue] = useState<Tr[]>([])
  const [frozen, setFrozen] = useState<Us[]>([])
  const [ips, setIps] = useState<Ip[]>([])
  const [severity, setSeverity] = useState('')

  const load = useCallback(async () => {
    const q = severity ? `?severity=${severity}` : ''
    const [s, e, t, u, i] = await Promise.all([
      api<Stats>('/admin/stats'), api<Ev[]>(`/admin/events${q}`), api<Tr[]>('/admin/transfers?status=review'),
      api<Us[]>('/admin/users?status=frozen'), api<Ip[]>('/admin/blocked-ips'),
    ])
    setStats(s); setEvents(e); setQueue(t); setFrozen(u); setIps(i)
  }, [severity])

  useEffect(() => {
    void load()
    const timer = setInterval(() => void load(), 10_000) // панель обновляется каждые 10 секунд
    return () => clearInterval(timer)
  }, [load])

  const act = async (path: string, body?: unknown) => { await api(path, 'POST', body); await load() }

  return (
    <>
      <div className="card">
        <h1>Панель аналитика</h1>
        {stats && (
          <div className="stats">
            <div className="stat"><b>{stats.users}</b>пользователей</div>
            <div className="stat"><b>{stats.frozenUsers}</b>заморожено</div>
            <div className="stat"><b>{stats.blockedIps}</b>IP заблокировано</div>
            <div className="stat"><b>{stats.transfers.review ?? 0}</b>на проверке</div>
            <div className="stat"><b>{stats.transfers.blocked ?? 0}</b>блокировок переводов</div>
          </div>
        )}
      </div>
      <div className="card">
        <h2>Очередь проверки</h2>
        <table>
          <thead><tr><th>№</th><th>Клиент</th><th>Сумма</th><th>Риск</th><th>Причины</th><th /></tr></thead>
          <tbody>
            {queue.map((t) => (
              <tr key={t.id}>
                <td>{t.id}</td><td>{t.email}</td><td>{Number(t.amount).toLocaleString('ru-RU')} ₽</td><td>{t.riskScore}</td>
                <td>{t.reasons.map((r) => r.rule).join(', ')}</td>
                <td>
                  <button className="small" onClick={() => void act(`/admin/transfers/${t.id}/approve`)}>Одобрить</button>
                  <button className="small" onClick={() => void act(`/admin/transfers/${t.id}/reject`)}>Отклонить</button>
                </td>
              </tr>
            ))}
            {!queue.length && <tr><td colSpan={6}>Очередь пуста</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="card">
        <h2>Замороженные учётные записи</h2>
        <table><tbody>
          {frozen.map((u) => (
            <tr key={u.id}><td>{u.email}</td><td><button className="small" onClick={() => void act(`/admin/users/${u.id}/unfreeze`)}>Разморозить</button></td></tr>
          ))}
          {!frozen.length && <tr><td>Нет</td></tr>}
        </tbody></table>
      </div>
      <div className="card">
        <h2>Заблокированные IP</h2>
        <table><tbody>
          {ips.map((i) => (
            <tr key={i.ip}><td>{i.ip}</td><td>{i.reason}</td><td>{Math.ceil(i.ttlSec / 60)} мин</td>
              <td><button className="small" onClick={() => void act('/admin/blocked-ips/unblock', { ip: i.ip })}>Разблокировать</button></td></tr>
          ))}
          {!ips.length && <tr><td>Нет</td></tr>}
        </tbody></table>
      </div>
      <div className="card">
        <div className="row"><h2 style={{ margin: 0 }}>Журнал событий</h2>
          <select style={{ width: 160 }} value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">все</option><option value="info">info</option><option value="low">low</option>
            <option value="medium">medium</option><option value="high">high</option><option value="critical">critical</option>
          </select>
        </div>
        <table>
          <thead><tr><th>Время</th><th>Тип</th><th>Уровень</th><th>Email</th><th>IP</th></tr></thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.id}><td>{new Date(e.createdAt).toLocaleTimeString('ru-RU')}</td><td>{e.type}</td>
                <td><span className={`badge ${e.severity}`}>{e.severity}</span></td><td>{e.email}</td><td>{e.ip}</td></tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}
