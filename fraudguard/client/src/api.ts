import { deviceId } from './fingerprint'

export class ApiError extends Error {
  status: number
  data: Record<string, unknown>
  constructor(status: number, data: Record<string, unknown>) {
    super(String(data.error ?? `Ошибка ${status}`))
    this.status = status
    this.data = data
  }
}

// Единая обёртка над fetch: cookie с сеансом, заголовок устройства, разбор ошибок
export async function api<T = unknown>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Device-Id': deviceId() },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok && res.status !== 202) throw new ApiError(res.status, data)
  return data as T
}
