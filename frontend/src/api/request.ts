declare global {
  interface Window {
    codexProxyPlugin: {
      readonly theme: 'light' | 'dark'
      request(input: {
        path: string
        method: string
        body?: string
        contentType?: string
      }): Promise<{ status: number; body: ArrayBuffer }>
    }
  }
}
export async function request<T>(path: string, data?: unknown): Promise<T> {
  if (!window.codexProxyPlugin) throw new Error('请在 CPR 管理端打开插件')
  const res = await window.codexProxyPlugin.request({
    path,
    ...(data === undefined
      ? { method: 'GET' }
      : {
          method: 'POST',
          body: JSON.stringify(data),
          contentType: 'application/json',
        }),
  })
  const result = JSON.parse(new TextDecoder().decode(res.body))
  if (res.status !== 200)
    throw new Error(result.message || '操作未完成，请刷新后重试')
  return result
}
