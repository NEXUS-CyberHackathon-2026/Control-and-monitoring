// טעינת כל מה שידוע על אירוע אבטחה: האירוע (עם כל הראיות), יומן הקיבוץ, אפשרויות בלימה, התאוששות,
// והניתוח המלא של הזיהוי (B1). מתעדכן כשהאירוע משתנה בזמן אמת (updated_at מה-WS).
import { useCallback, useEffect, useRef, useState } from 'react';

import { controlApi } from '../api/controlApi';
import { useSoc } from '../store/socContext';

async function loadMergeLog(id, signal) {
    const items = [];
    for (let offset = 0; offset < 10000; offset += 1000) {
        const page = await controlApi.incidentDetections(id, { offset, limit: 1000 }, { signal });
        items.push(...page.items);
        if (!page.has_more) break;
    }
    return items;
}

// הניתוח של הזיהוי המבוקש, ואם נפלט ממגבלת השמירה – של הזיהוי האחרון שעדיין שמור
export async function loadAnalysis(candidates, signal) {
    const tried = [];
    for (const detectionId of candidates.slice(0, 8)) {
        const result = await controlApi.detectionAnalysis(detectionId, { signal });
        if (!result.notFound) return { detectionId, report: result.data.analysis, record: result.data.record, tried };
        tried.push({ detectionId, reason: result.detail });
    }
    return { detectionId: null, report: null, record: null, tried };
}

export function useIncidentDetail(incidentId) {
    const { state, actions } = useSoc();
    const live = state.incidents[incidentId];
    const [detail, setDetail] = useState({ loading: true, error: null, notFound: false, mergeLog: [], analysis: null });
    const [selectedDetection, setSelectedDetection] = useState(null);
    const lastLoaded = useRef(null);

    const load = useCallback(async signal => {
        try {
            const incident = await actions.loadIncident(incidentId, { signal });
            if (!incident) {
                setDetail(d => ({ ...d, loading: false, notFound: true }));
                return;
            }
            const [mergeLog] = await Promise.all([
                loadMergeLog(incidentId, signal),
                actions.loadIncidentExtras(incidentId, { signal }),
            ]);
            lastLoaded.current = incident.updated_at;
            setDetail(d => ({ ...d, loading: false, error: null, notFound: false, mergeLog }));
        } catch (error) {
            if (!signal.aborted) setDetail(d => ({ ...d, loading: false, error }));
        }
    }, [incidentId, actions]);

    useEffect(() => {
        const controller = new AbortController();
        setDetail({ loading: true, error: null, notFound: false, mergeLog: [], analysis: null });
        setSelectedDetection(null);
        load(controller.signal);
        return () => controller.abort();
    }, [load]);

    // עדכון חי: אם האירוע השתנה (זיהוי נוסף צורף / שינוי שלב) – טוענים מחדש, לכל היותר כל 10 שניות
    useEffect(() => {
        if (!live?.updated_at || !lastLoaded.current || live.updated_at === lastLoaded.current) return undefined;
        const controller = new AbortController();
        const timer = setTimeout(() => load(controller.signal), 10000);
        return () => { clearTimeout(timer); controller.abort(); };
    }, [live?.updated_at, load]);

    // הניתוח המלא: הזיהוי שנבחר, אחרת האחרון שצורף, אחרת זה שפתח את האירוע
    const detectionIds = live?.detection_ids || [];
    const wanted = selectedDetection || live?.latest_detection?.detection_id || live?.detection?.detection_id;
    useEffect(() => {
        if (!wanted) return undefined;
        const controller = new AbortController();
        const candidates = [wanted, ...[...detectionIds].reverse().filter(id => id !== wanted)];
        setDetail(d => ({ ...d, analysis: { loading: true } }));
        loadAnalysis(candidates, controller.signal)
            .then(result => !controller.signal.aborted && setDetail(d => ({ ...d, analysis: { loading: false, ...result, wanted } })))
            .catch(error => !controller.signal.aborted && setDetail(d => ({ ...d, analysis: { loading: false, error, wanted } })));
        return () => controller.abort();
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [wanted]);

    return {
        incident: live && !live.partial ? live : null, ...detail,
        options: state.options[incidentId], recoveries: state.recoveries[incidentId] || [],
        actions: state.actions[incidentId] || [], selectDetection: setSelectedDetection, selectedDetection: wanted,
    };
}
