// עטיפה דקה ל-fetch: timeout, שגיאה עם קוד וסיבה, ו-404 שאפשר להפוך ל-null במקום חריגה.

export class ApiError extends Error {
    constructor(message, { status = 0, detail = null, url = '' } = {}) {
        super(message);
        this.name = 'ApiError';
        this.status = status;     // 0 = אין תקשורת (רשת/timeout)
        this.detail = detail;
        this.url = url;
    }
}

export async function fetchJson(url, { signal, timeoutMs = 10000, allow404 = false } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new DOMException('timeout', 'TimeoutError')), timeoutMs);
    const onAbort = () => controller.abort(signal.reason);
    signal?.addEventListener('abort', onAbort);
    try {
        const response = await fetch(url, { signal: controller.signal, headers: { Accept: 'application/json' } });
        if (response.status === 404 && allow404) {
            const body = await response.json().catch(() => ({}));
            return { notFound: true, detail: body.detail ?? null };
        }
        if (!response.ok) {
            const body = await response.json().catch(() => ({}));
            let detail = typeof body.detail === 'string' ? body.detail : body.detail ? JSON.stringify(body.detail) : null;
            if (!detail) {
                // תשובה בלי גוף: בדרך כלל ה-proxy לא הצליח להגיע לשירות
                detail = response.status >= 500 ? `השירות לא זמין (HTTP ${response.status})` : `HTTP ${response.status}`;
            }
            throw new ApiError(`HTTP ${response.status}`, { status: response.status, detail, url });
        }
        const data = await response.json();
        return allow404 ? { notFound: false, data, headers: response.headers } : data;
    } catch (error) {
        if (error instanceof ApiError) throw error;
        if (signal?.aborted) throw error;
        throw new ApiError(error?.name === 'TimeoutError' || controller.signal.aborted ? 'timeout' : 'network error',
            { status: 0, url });
    } finally {
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
    }
}

export function withQuery(path, params = {}) {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
        if (value !== undefined && value !== null && value !== '') query.set(key, String(value));
    }
    const text = query.toString();
    return text ? `${path}?${text}` : path;
}
