// Идентификатор устройства: случайный, создаётся один раз и хранится в localStorage.
// Сервер объединяет его с User-Agent и получает отпечаток устройства
export function deviceId(): string {
  let id = localStorage.getItem('deviceId')
  if (!id) {
    id = crypto.randomUUID()
    localStorage.setItem('deviceId', id)
  }
  return id
}
