// פאנל צד לאירוע אחד: כל השדות, המדדים והתגיות מה-Parser, הזיהוי שהאירוע הפעיל, ואירועי האבטחה שהוא חלק מהם.
import { useEffect, useState } from 'react';

import { controlApi } from '../../api/controlApi';
import { fmtDateTime, fmtPct, fmtValue } from '../../domain/format';
import {
    CATEGORY_LABEL, EVENT_TYPE_LABEL, SEVERITY_LABEL, SOURCE_LABEL, VERDICT_LABEL, componentName, label,
} from '../../domain/labels';
import { severityLevel, verdictLevel } from '../../domain/status';
import { routeHref } from '../../hooks/useHashRoute';
import { useSoc } from '../../store/socContext';
import { detectionForEvent } from '../../store/selectors';
import { Drawer, ErrorState, KeyValue, Loading, StatusBadge } from './ui';

export default function EventDrawer({ eventId, onClose }) {
    const { state } = useSoc();
    const [remote, setRemote] = useState({ loading: true, data: null, error: null });

    useEffect(() => {
        const controller = new AbortController();
        controlApi.event(eventId, { signal: controller.signal })
            .then(r => setRemote({ loading: false, data: r.notFound ? null : r.data, error: r.notFound ? { detail: 'האירוע לא נמצא בבקרה' } : null }))
            .catch(error => !controller.signal.aborted && setRemote({ loading: false, data: null, error }));
        return () => controller.abort();
    }, [eventId]);

    const event = remote.data?.event || state.events.byId[eventId];
    const record = remote.data?.detection || detectionForEvent(state, eventId);
    const incidentIds = remote.data?.incident_ids || [];

    return (
        <Drawer title={`אירוע ${eventId}`} onClose={onClose}>
            {remote.loading && !event && <Loading />}
            {remote.error && !event && <ErrorState error={remote.error} what="האירוע" />}
            {event && (
                <>
                    <KeyValue rows={[
                        ['זמן האירוע', fmtDateTime(event.time)],
                        ['התקבל בבקרה', `${fmtDateTime(event.received_at)}${event.ingest_delay_sec != null ? ` (השהיה ${event.ingest_delay_sec} שנ')` : ''}`],
                        ['מספר רץ (seq)', remote.data?.seq ?? event.seq],
                        ['מקור', label(SOURCE_LABEL, event.source)],
                        ['רכיב', componentName(event.component_id)],
                        ['סוג רכיב / אזור', [event.component_type, event.zone].filter(Boolean).join(' · ') || '—'],
                        ['סוג אירוע', `${label(EVENT_TYPE_LABEL, event.event_type)} (${event.event_type})`],
                        ['קטגוריה', label(CATEGORY_LABEL, event.category)],
                        ['חומרה', event.severity ? <StatusBadge level={severityLevel(event.severity)} text={label(SEVERITY_LABEL, event.severity)} /> : '—'],
                        ['יוזם (actor)', event.actor],
                        ['מזהה במחולל', <span className="mono">{event.generator_event_id || '—'}</span>],
                    ]} />
                    {event.tags?.length > 0 && <>
                        <div className="section-title">תגיות (מה-Parser)</div>
                        <div className="chips">{event.tags.map(t => <span className="chip mono" key={t}>{t}</span>)}</div>
                    </>}
                    {Object.keys(event.metrics || {}).length > 0 && <>
                        <div className="section-title">מדדים מספריים</div>
                        <KeyValue rows={Object.entries(event.metrics).map(([k, v]) => [<span className="mono">{k}</span>, fmtValue(v)])} />
                    </>}
                    <div className="section-title">שדות גולמיים (details)</div>
                    <pre className="json">{JSON.stringify(event.details, null, 2)}</pre>

                    <div className="section-title">תוצאת הזיהוי שהאירוע הפעיל</div>
                    {record ? (
                        <KeyValue rows={[
                            ['החלטה', <StatusBadge level={verdictLevel(record.detection.verdict)} text={label(VERDICT_LABEL, record.detection.verdict)} />],
                            ['ביטחון', fmtPct(record.detection.confidence)],
                            ['חלון', `${fmtDateTime(record.window_start)} – ${fmtDateTime(record.window_end)}`],
                            ['רכיבים', record.detection.components.join(', ') || '—'],
                            ['ראיות', `${record.detection.evidence.length} אירועים`],
                            ['הסבר', record.detection.reason],
                            ['ניתוח מלא', record.analysis_available
                                ? <a href={routeHref('investigation', ['det', record.detection.detection_id])}>פתיחת תהליך ההחלטה</a>
                                : <span className="muted">לא נשמר (מגבלת שמירה)</span>],
                            ['זרימת עיבוד', <a href={routeHref('pipeline', [eventId])}>הצגת כל השלבים</a>],
                        ]} />
                    ) : <div className="muted">לא נמצא זיהוי לאירוע הזה (ייתכן שהזיהוי נכשל או לא נשמר).</div>}

                    <div className="section-title">אירועי אבטחה שמכילים את האירוע</div>
                    {incidentIds.length
                        ? <div className="chips">{incidentIds.map(id => <a className="chip" key={id} href={routeHref('investigation', [id])}>{id}</a>)}</div>
                        : <div className="muted">האירוע אינו ראיה באף אירוע אבטחה.</div>}
                </>
            )}
        </Drawer>
    );
}
