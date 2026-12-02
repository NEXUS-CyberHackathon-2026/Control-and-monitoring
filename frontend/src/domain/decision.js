// פירוק החלטת הזיהוי מתוך הניתוח המלא שהבקרה שמרה (GET /detections/{id}/analysis).
// לא מחשב החלטה מחדש – רק מסדר את מה שמנוע הזיהוי החזיר כדי להציג אותו.

// לאיזה צד כל מאפיין של המודל מצביע (לתצוגה בלבד; תואם את המיפוי בשירות הזיהוי/הבקרה)
const ATTACK_FEATURES = new Set([
    'login_failed', 'max_failed_per_ip', 'failed_external', 'success_after_failures', 'success_external',
    'success_external_no_mfa', 'weak_auth_success', 'distinct_failed_users', 'privilege_escalation',
    'login_from_component', 'max_ports_per_src', 'max_dst_per_src', 'unusual_flows', 'uncommon_port_flows',
    'net_denied_reset', 'log_external_bytes', 'log_max_external_flow', 'external_flows', 'unsafe_green_change',
    'unknown_plan_change', 'unknown_sign_change', 'local_change', 'change_external_src', 'change_by_external_user',
    'change_by_admin', 'config_changes', 'content_changes', 'police_sign', 'heartbeat_unknown_message',
    'heartbeat_unsafe_green',
]);
const FAULT_FEATURES = new Set([
    'status_degraded', 'status_down', 'status_error', 'error_codes', 'max_error_count', 'max_cpu', 'max_memory',
    'min_fps', 'log_max_latency', 'min_battery', 'net_timeout', 'net_failed', 'recovery_reasons', 'timeout_ratio',
    'components_with_problems', 'priority_denied',
]);

export const featureSide = name => (ATTACK_FEATURES.has(name) ? 'attack' : FAULT_FEATURES.has(name) ? 'fault' : 'context');

export const OVERRIDE_THRESHOLD = 0.6;   // DETECT_ML_OVERRIDE בשירות הזיהוי (ברירת מחדל)

export function buildDecision(report) {
    if (!report) return null;
    const a = report.analysis || {};
    const ml = a.ml && !a.ml.skipped ? a.ml : null;
    const rulesVerdict = a.fusion?.rules_verdict || report.verdict;
    const final = report.verdict;
    let mode, explanation;
    if (!ml) {
        mode = 'rules_only';
        explanation = a.ml?.skipped
            ? `המודל לא הופעל: ${a.ml.skipped}. ההחלטה של מנוע החוקים בלבד.`
            : 'אין פלט מודל בניתוח הזה – ההחלטה של מנוע החוקים בלבד.';
    } else if (ml.verdict === rulesVerdict) {
        mode = 'agree';
        explanation = `החוקים והמודל מסכימים (${rulesVerdict}). הביטחון משולב: 1−(1−p_חוקים)(1−p_מודל).`;
    } else if (final === ml.verdict) {
        mode = 'override';
        explanation = `החוקים אמרו ${rulesVerdict}, אבל המודל בטוח ב-${ml.verdict} (${Math.round(ml.confidence * 100)}% ≥ ${OVERRIDE_THRESHOLD * 100}%) – המודל הכריע.`;
    } else {
        mode = 'rules_kept';
        explanation = `המודל נטה ל-${ml.verdict} בביטחון ${Math.round(ml.confidence * 100)}% (מתחת לסף ${OVERRIDE_THRESHOLD * 100}%) – החלטת החוקים נשמרה והביטחון הופחת.`;
    }
    const features = (ml?.top_features || []).map(f => ({ ...f, side: featureSide(f.feature) }));
    const pAttack = ml?.probabilities?.attack ?? null;
    const pFault = ml?.probabilities?.fault ?? null;
    return {
        detectionId: report.detection_id, final, confidence: report.confidence, severity: report.severity,
        status: report.status, summary: report.summary, reasoning: report.reasoning,
        rulesVerdict, ruleApplied: a.decision?.rule_applied, ruleScore: a.decision?.score,
        attackIndicators: a.decision?.attack_indicators, independentEvidence: a.decision?.independent_evidence,
        ml, mlSkipped: a.ml?.skipped || null, mode, explanation, features,
        attackVsFault: pAttack != null ? { pAttack, pFault, margin: pAttack - pFault } : null,
        attackSideWeight: features.filter(f => f.side === 'attack').reduce((s, f) => s + f.weight, 0),
        faultSideWeight: features.filter(f => f.side === 'fault').reduce((s, f) => s + f.weight, 0),
        evidence: report.evidence || [], sequence: report.attack_sequence || [], context: report.external_context || [],
        entryPoint: report.entry_point, engines: report.engines_run || [], missing: report.missing_information || [],
        intake: a.intake, window: report.window, next: report.recommended_next_step,
        engineResults: ['lateral_movement', 'anomaly_detection', 'fault_detection', 'correlation']
            .filter(k => a[k]).map(k => ({ engine: k, findings: a[k].findings?.length || 0, checks: a[k].checks_run || [],
                skipped: a[k].skipped_missing_data || [] })),
    };
}
