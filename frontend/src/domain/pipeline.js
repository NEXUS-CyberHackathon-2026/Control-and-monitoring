// שלבי העיבוד של אירוע אחד – לפי מה שבאמת קורה בקוד (control → parser → control → detect → control → …),
// עם הקלט, הפלט, הסטטוס והראיות של כל שלב, מתוך הנתונים שנשמרו בפועל. לא ממציא שלב שלא רץ.
import { buildDecision } from './decision';
import { fmtNum, fmtPct } from './format';
import { CATEGORY_LABEL, PHASE_LABEL, VERDICT_LABEL, label } from './labels';

// done = רץ והצליח · skipped = לא רלוונטי/לא הופעל · failed = נכשל · pending = ממתין · unavailable = אין מידע שמור
export const STAGE_STATUS = {
    done: ['normal', 'בוצע'], skipped: ['unknown', 'דולג'], failed: ['critical', 'נכשל'],
    pending: ['warning', 'ממתין'], unavailable: ['unknown', 'אין מידע שמור'],
};

export function buildStages({ event, seq, record, report, incident, mergeEntry, options, recoveries, parserAnomalies }) {
    const decision = buildDecision(report);
    const stages = [];
    const add = (id, title, service, purpose, status, input, output, evidence = []) =>
        stages.push({ id, title, service, purpose, status, input, output, evidence });

    add('ingest', 'קליטת אירוע', 'Control · POST /ingest',
        'מקבל רשומה גולמית מהמחולל/מקור חיצוני ומעביר אותה לעיבוד.', 'done',
        `רשומה גולמית {source, received_at, raw} ממקור ${event.source}`,
        'הרשומה נשלחה ל-Parser',
        [`התקבל ב-${event.received_at || '—'}`, event.ingest_delay_sec != null && `השהיית המקור: ${event.ingest_delay_sec} שנ'`]);

    const enriched = event.category != null;
    add('parse', 'עיבוד ונרמול', 'Parser · POST /parse',
        'מפרק את הרשומה (city_system: "key=value"; משטרה/מד"א/Waze: JSON) לאירוע אחיד ומעשיר אותו.',
        enriched ? 'done' : 'unavailable',
        'raw (מחרוזת או אובייקט)',
        'EVENT: event_id, time, source, component_id, event_type, actor, details + severity, category, metrics, tags',
        enriched ? [`קטגוריה: ${label(CATEGORY_LABEL, event.category)}`, `${Object.keys(event.metrics || {}).length} מדדים מספריים`,
            event.tags?.length ? `תגיות: ${event.tags.join(', ')}` : 'אין תגיות חשודות',
            ...(parserAnomalies || []).map(a => `⚠ חריגה ב-Parser: ${a.message}`)] : ['האירוע לא כולל שדות העשרה']);

    add('validate', 'אימות בבקרה', 'Control',
        'בודק שהאירוע עומד בחוזה (ParsedEvent), שהרכיב קיים ב-assets, מונע כפילויות, נותן מספר רץ ומשדר ל-UI.', 'done',
        'EVENT מה-Parser', `נשמר עם seq ${seq ?? '—'} ושודר ב-WebSocket`,
        [`רכיב: ${event.component_id || 'אין (מקור חיצוני)'}`, `event_id: ${event.event_id}`]);

    add('window', 'בניית חלון', 'Control',
        'לכל אירוע הבקרה בונה חלון של 5 הדקות שמסתיימות בו ושולחת אותו לזיהוי.',
        record ? 'done' : 'failed',
        'כל האירועים בבקרה', record ? `חלון ${record.window_start} – ${record.window_end}` : 'לא נמצא זיהוי לאירוע',
        report?.analysis?.intake ? [`${report.analysis.intake.received} אירועים בחלון, ${report.analysis.intake.accepted} התקבלו בזיהוי`] : []);

    const ml = decision?.ml;
    const noReport = record && !report;
    add('features', 'חילוץ מאפיינים', 'Detection · engine/ml/features.py',
        '57 מאפיינים לחלון: הזדהות, רשת, שינויים, טלמטריה והקשר חיצוני – כל אחד מקודד תכונה שמבדילה תקלה ממתקפה.',
        !record ? 'skipped' : noReport ? 'unavailable' : ml ? 'done' : 'skipped',
        'אירועי החלון', ml ? `${decision.features.length} מאפיינים חריגים (z ≥ 2)` : decision?.mlSkipped || '—',
        (decision?.features || []).slice(0, 5).map(f => `${f.description}: ${fmtNum(f.value)} (תקין ≈ ${fmtNum(f.normal_mean)}, z=${fmtNum(f.z, 1)})`));

    add('anomaly', 'זיהוי חריגות', 'Detection · Isolation Forest + מנוע anomaly',
        'Isolation Forest (אומן על חלונות תקינים בלבד) מודד עד כמה החלון חריג; מנוע החוקים מחפש חריגות ערכים וקצבים.',
        !record ? 'skipped' : noReport ? 'unavailable' : 'done',
        'וקטור המאפיינים + אירועי החלון',
        ml ? `ציון חריגות ${ml.anomaly_score.toFixed(2)}` : 'Isolation Forest לא הופעל',
        decision ? decision.engineResults.filter(e => e.engine === 'anomaly_detection').map(e => `מנוע החריגות: ${e.findings} ממצאים`) : []);

    add('classify', 'סיווג', 'Detection · Random Forest',
        'מסווג מפוקח (300 עצים) שאומן על חלונות מתויגים מהמחולל: הסתברות normal / fault / attack.',
        !record ? 'skipped' : noReport ? 'unavailable' : ml ? 'done' : 'skipped',
        'וקטור המאפיינים',
        ml ? `${label(VERDICT_LABEL, ml.verdict)} (${fmtPct(ml.confidence, 1)})` : decision?.mlSkipped || '—',
        ml ? Object.entries(ml.probabilities).map(([k, v]) => `${label(VERDICT_LABEL, k)}: ${fmtPct(v, 1)}`) : []);

    add('rules', 'מנוע חוקים', 'Detection · lateral / anomaly / fault / correlation / context / decision',
        'ארבעה מנועי חוקים, קיבוץ ממצאים לאשכולות, הקשר חיצוני (משטרה/Waze/מד"א), והחלטת חוקים.',
        !record ? 'skipped' : noReport ? 'unavailable' : 'done',
        'אירועי החלון + assets + baseline',
        decision ? `${label(VERDICT_LABEL, decision.rulesVerdict)} · ${decision.ruleApplied || ''}` : '—',
        decision ? [...decision.engineResults.map(e => `${e.engine}: ${e.findings} ממצאים`),
            ...decision.evidence.slice(0, 4).map(e => `${e.type}: ${e.description}`)] : []);

    add('fusion', 'החלטה סופית (איחוד)', 'Detection · engine/ml/fusion.py',
        'מאחד חוקים ומודל: הסכמה מחזקת; מודל בטוח (≥60%) גובר; מודל לא בטוח רק מוריד ביטחון.',
        record ? 'done' : 'failed',
        'החלטת החוקים + הסתברויות המודל',
        record ? `${label(VERDICT_LABEL, record.detection.verdict)} · ביטחון ${fmtPct(record.detection.confidence)}` : '—',
        [decision?.explanation || (record ? 'הניתוח המלא לא שמור – רק התוצאה ידועה' : '')]);

    const verdict = record?.detection.verdict;
    add('group', 'קיבוץ לאירוע אבטחה', 'Control · incident_grouping',
        'זיהוי attack/fault מצורף לאירוע פתוח מתאים (ראיות, רכיבים, קטגוריה, IP, זמן) או פותח אירוע חדש.',
        !verdict || verdict === 'normal' ? 'skipped' : incident ? 'done' : 'pending',
        'הזיהוי + אירועים פתוחים',
        verdict === 'normal' ? 'לא נוצר אירוע (תוצאה תקינה)' : incident ? `${incident.incident_id} (${mergeEntry?.rationale || ''})` : '—',
        mergeEntry ? [`נוספו ${mergeEntry.added_event_ids.length} ראיות חדשות`, mergeEntry.score != null && `ציון התאמה ${mergeEntry.score}`] : []);

    let followStatus = 'skipped', followOut = 'לא רלוונטי', followEvidence = [];
    if (incident && verdict === 'attack') {
        followStatus = incident.investigation ? 'done' : incident.status === 'investigating' ? 'pending' : 'unavailable';
        followOut = incident.investigation
            ? `מחקר: ${incident.investigation.attack_type}, חומרה ${incident.investigation.severity} · ${options?.options?.length || 0} אפשרויות בלימה`
            : 'המחקר לא הושלם';
        followEvidence = [`שלב: ${label(PHASE_LABEL, incident.status)}`, incident.containment_entry_point_fallback && `entry_point חלופי לבלימה: ${incident.containment_entry_point_fallback}`];
    } else if (incident && verdict === 'fault') {
        const last = recoveries?.[recoveries.length - 1];
        followStatus = last ? 'done' : 'pending';
        followOut = last ? `התאוששות: ${last.overall} (${last.progress_pct}%)` : 'ממתין להערכת התאוששות';
        followEvidence = [`שלב: ${label(PHASE_LABEL, incident.status)}`];
    }
    add('respond', verdict === 'fault' ? 'התאוששות' : 'חקירה ובלימה', verdict === 'fault' ? 'Recover' : 'Investigate → Contain',
        'מתקפה: מחקר ואז המלצות בלימה (ביצוע רק באישור). תקלה: הערכת התאוששות.',
        followStatus, 'האירוע המקובץ', followOut, followEvidence);

    return stages.map(s => ({ ...s, evidence: s.evidence.filter(Boolean) }));
}
