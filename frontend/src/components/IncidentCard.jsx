
import {
    ScanSearch,
    ShieldCheck,
    AlertTriangle,
    Crosshair
} from 'lucide-react';

import { assets } from '../data/assets';

const attackNames = {
    compromised_admin_account: 'השתלטות על חשבון ניהול'
};

const severityNames = {
    critical: 'קריטית',
    high: 'גבוהה',
    medium: 'בינונית',
    low: 'נמוכה'
};

const actionNames = {
    isolate: 'בידוד',
    shutdown: 'השבתה'
};

const riskNames = {
    low: 'נמוך',
    medium: 'בינוני',
    high: 'גבוה'
};

const serviceNames = {
    traffic_flow: 'זרימת תנועה',
    road_info: 'מידע לנהגים',
    emergency_priority: 'תעדוף רכבי חירום'
};

function getAssetName(id) {
    return assets.find(asset =>
        asset.component_id === id
    )?.name || id;
}

export default function IncidentCard({
    incident,
    investigation,
    containment
}) {
    const detection = incident.detection;
    const hasOptions = containment?.options?.length > 0;
    const affected = investigation?.affected_components || [];

    const currentStage = hasOptions
        ? 'המלצות בלימה'
        : investigation
            ? 'חקירה'
            : 'זיהוי';

    const confidence = detection?.confidence;

    return (
        <section className="incident-card compact-incident">

            {/* שם המתקפה */}
            <h3 className="incident-title">
                {attackNames[investigation?.attack_type]
                    || investigation?.attack_type
                    || 'מתקפת סייבר בבדיקה'}
            </h3>

            {/* תיאור קצר */}
            <p className="incident-summary">
                {investigation?.summary || detection?.reason}
            </p>

            {/* חומרה, ודאות ושלב נוכחי */}
            <div className="compact-metrics">

                <span>
                    חומרה:{' '}
                    <strong className={
                        `compact-severity severity-${investigation?.severity}`
                    }>
                        {severityNames[investigation?.severity]
                            || investigation?.severity
                            || 'טרם נקבעה'}
                    </strong>
                </span>

                <span>
                    ודאות:{' '}
                    <strong>
                        {typeof confidence === 'number'
                            ? `${Math.round(confidence * 100)}%`
                            : '—'}
                    </strong>
                </span>

                <span className="compact-stage">
                    <ScanSearch size={14} />
                    שלב: {currentStage}
                </span>

            </div>

            {/* נקודת חדירה */}
            {investigation?.entry_point && (
                <div className="compact-entry">
                    <Crosshair size={15} />
                    <span>נקודת חדירה:</span>
                    <strong>
                        {getAssetName(investigation.entry_point)}
                    </strong>
                </div>
            )}

            {/* רכיבים שנפגעו */}
            {affected.length > 0 && (
                <div className="compact-affected">

                    <span>
                        רכיבים שנפגעו ({affected.length}):
                    </span>

                    <div className="component-tags">
                        {affected.map(id => (
                            <span
                                key={id}
                                className="component-tag"
                            >
                                {getAssetName(id)}
                            </span>
                        ))}
                    </div>

                </div>
            )}

            {/* חלופות בלימה */}
            {hasOptions && (
                <div className="compact-containment">

                    <h4>חלופות בלימה</h4>

                    {containment.options.map(option => (

                        <div
                            key={option.option_id}
                            className={`containment-option ${
                                option.recommended
                                    ? 'recommended-option'
                                    : ''
                            }`}
                        >

                            <div className="option-header">

                                {option.recommended
                                    ? <ShieldCheck size={17} />
                                    : <AlertTriangle size={17} />
                                }

                                <strong>
                                    {actionNames[option.action]
                                        || option.action}
                                    {' — '}
                                    {getAssetName(option.target)}
                                </strong>

                                {option.recommended && (
                                    <span className="recommended-label">
                                        מומלץ
                                    </span>
                                )}

                            </div>

                            <div className="compact-option-metrics">

                                <span className={`risk-label risk-${option.risk}`}>
                                    סיכון {riskNames[option.risk]
                                        || option.risk}
                                </span>

                                <span>
                                    בלימה:{' '}
                                    {option.stops_threat === 'full'
                                        ? 'מלאה'
                                        : option.stops_threat === 'partial'
                                            ? 'חלקית'
                                            : option.stops_threat || '—'}
                                </span>

                            </div>

                            <div className="compact-service-impact">
                                השפעה על שירותים:{' '}
                                {option.service_impact?.length
                                    ? option.service_impact
                                        .map(service =>
                                            serviceNames[service]
                                            || service
                                        ).join(', ')
                                    : 'ללא פגיעה צפויה'}
                            </div>

                            {/* נימוק מפורט - נפתח בלחיצה */}
                            {option.reason && (
                                <details className="option-expand">
                                    <summary>נימוק להמלצה</summary>
                                    <p>{option.reason}</p>
                                </details>
                            )}

                        </div>
                    ))}

                </div>
            )}

        </section>
    );
}
