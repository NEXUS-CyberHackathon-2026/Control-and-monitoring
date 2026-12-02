// ניתוב פשוט לפי hash (#/page/param?x=1) – בלי ספרייה נוספת.
import { useCallback, useEffect, useState } from 'react';

function parse() {
    const raw = window.location.hash.replace(/^#\/?/, '');
    const [path, queryText = ''] = raw.split('?');
    const [page = 'overview', ...params] = path.split('/').filter(Boolean).map(decodeURIComponent);
    return { page, params, query: Object.fromEntries(new URLSearchParams(queryText)) };
}

export function routeHref(page, params = [], query = {}) {
    const path = [page, ...params.map(encodeURIComponent)].join('/');
    const q = new URLSearchParams(Object.entries(query).filter(([, v]) => v != null && v !== '')).toString();
    return `#/${path}${q ? `?${q}` : ''}`;
}

export function useHashRoute() {
    const [route, setRoute] = useState(parse);
    useEffect(() => {
        const onChange = () => setRoute(parse());
        window.addEventListener('hashchange', onChange);
        return () => window.removeEventListener('hashchange', onChange);
    }, []);
    const navigate = useCallback((page, params, query) => {
        window.location.hash = routeHref(page, params, query);
    }, []);
    return { ...route, navigate };
}
