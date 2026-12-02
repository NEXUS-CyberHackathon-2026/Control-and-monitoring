// משיכה חוזרת (לאנליטיקה של ה-Parser): ביטול בקשות ישנות, עצירה כשהלשונית מוסתרת, ושמירת הנתון האחרון בשגיאה.
import { useCallback, useEffect, useRef, useState } from 'react';

export function usePolling(fetcher, intervalMs, deps = []) {
    const [result, setResult] = useState({ data: null, error: null, loading: true, updatedAt: null });
    const fetcherRef = useRef(fetcher);
    useEffect(() => {
        fetcherRef.current = fetcher;
    });

    const run = useCallback(async signal => {
        try {
            const data = await fetcherRef.current({ signal });
            if (!signal.aborted) setResult({ data, error: null, loading: false, updatedAt: Date.now() });
        } catch (error) {
            if (!signal.aborted) setResult(r => ({ ...r, error, loading: false }));
        }
    }, []);

    useEffect(() => {
        let controller = new AbortController();
        setResult(r => ({ ...r, loading: true }));
        run(controller.signal);
        if (!intervalMs) return () => controller.abort();
        const timer = setInterval(() => {
            if (document.hidden) return;
            controller.abort();
            controller = new AbortController();
            run(controller.signal);
        }, intervalMs);
        return () => {
            clearInterval(timer);
            controller.abort();
        };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [run, intervalMs, ...deps]);

    return result;
}
