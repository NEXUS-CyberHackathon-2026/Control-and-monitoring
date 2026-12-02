// משיכה אחת משותפת של החריגות הסטטיסטיות מה-Parser (לכל המסכים ולפס ההתראות), כל 10 שניות.
import { useCallback, useMemo, useState } from 'react';

import { parserApi } from '../api/parserApi';
import { usePolling } from '../hooks/usePolling';
import { AnomalyContext } from './anomalyContext';

const READ_KEY = 'nexus.soc.readAlerts';

function loadRead() {
    try {
        return new Set(JSON.parse(localStorage.getItem(READ_KEY) || '[]'));
    } catch {
        return new Set();
    }
}

export function AnomalyProvider({ children }) {
    const anomalies = usePolling(({ signal }) => parserApi.anomalies({ limit: 500 }, { signal }), 10000);
    const [read, setRead] = useState(loadRead);

    const markRead = useCallback(ids => {
        setRead(previous => {
            const next = new Set(previous);
            for (const id of ids) next.add(id);
            const list = [...next].slice(-5000);              // לא לגדול בלי סוף
            localStorage.setItem(READ_KEY, JSON.stringify(list));
            return new Set(list);
        });
    }, []);

    const value = useMemo(() => ({ anomalies, read, markRead }), [anomalies, read, markRead]);
    return <AnomalyContext.Provider value={value}>{children}</AnomalyContext.Provider>;
}
