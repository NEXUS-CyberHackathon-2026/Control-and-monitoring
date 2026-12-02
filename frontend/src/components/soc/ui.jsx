// רכיבי UI קטנים ומשותפים לכל המסכים.
import { Activity, AlertTriangle, CheckCircle2, HelpCircle, Loader2, ShieldAlert, X } from 'lucide-react';

import { LEVELS } from '../../domain/status';

const LEVEL_ICON = { critical: ShieldAlert, warning: AlertTriangle, anomaly: Activity, normal: CheckCircle2, unknown: HelpCircle };

// סטטוס = צבע + אייקון + תווית (אף פעם לא צבע לבד)
export function StatusBadge({ level = 'unknown', text, title }) {
    const Icon = LEVEL_ICON[level] || HelpCircle;
    return (
        <span className="badge" style={{ '--c': LEVELS[level]?.color }} title={title}>
            <Icon size={12} aria-hidden />{text ?? LEVELS[level]?.text}
        </span>
    );
}

export function LevelIcon({ level, size = 16 }) {
    const Icon = LEVEL_ICON[level] || HelpCircle;
    return <Icon size={size} color={LEVELS[level]?.color} aria-label={LEVELS[level]?.text} />;
}

export function Card({ title, subtitle, actions, children, className = '', style }) {
    return (
        <section className={`card ${className}`} style={style}>
            {(title || actions) && (
                <div className="card-head">
                    <div>
                        {title && <h3>{title}</h3>}
                        {subtitle && <div className="sub">{subtitle}</div>}
                    </div>
                    {actions && <div className="actions">{actions}</div>}
                </div>
            )}
            {children}
        </section>
    );
}

export function Kpi({ label, value, sub, level, icon: Icon, onClick, className = '' }) {
    return (
        <div className={`card kpi ${onClick ? 'clickable' : ''} ${className}`} style={{ '--c': level ? LEVELS[level]?.color : undefined }}
            onClick={onClick} role={onClick ? 'button' : undefined} tabIndex={onClick ? 0 : undefined}
            onKeyDown={onClick ? e => e.key === 'Enter' && onClick() : undefined}>
            <div className="l">{Icon && <Icon size={14} aria-hidden />}{label}</div>
            <div className="v">{value ?? '—'}</div>
            {sub && <div className="s">{sub}</div>}
        </div>
    );
}

export function Legend({ items }) {
    return (
        <div className="legend">
            {items.map(item => (
                <span key={item.label}><i className={item.shape || ''} style={{ '--c': item.color }} />{item.label}</span>
            ))}
        </div>
    );
}

export function Select({ label, value, onChange, options, allLabel = 'הכל' }) {
    return (
        <label className="field">{label}
            <select value={value} onChange={e => onChange(e.target.value)}>
                {allLabel != null && <option value="">{allLabel}</option>}
                {options.map(o => (typeof o === 'string'
                    ? <option key={o} value={o}>{o}</option>
                    : <option key={o.value} value={o.value}>{o.label}</option>))}
            </select>
        </label>
    );
}

export function Segmented({ value, onChange, options }) {
    return (
        <div className="seg" role="radiogroup">
            {options.map(o => (
                <button key={o.value} type="button" role="radio" aria-checked={value === o.value}
                    className={value === o.value ? 'on' : ''} onClick={() => onChange(o.value)}>{o.label}</button>
            ))}
        </div>
    );
}

export const Loading = ({ text = 'טוען…' }) => (
    <div className="loading"><Loader2 size={16} className="spin" aria-hidden /> {text}</div>
);

export const EmptyState = ({ children = 'אין נתונים להצגה' }) => <div className="empty">{children}</div>;

export function ErrorState({ error, onRetry, what = 'הנתונים' }) {
    const detail = error?.status === 0 ? 'אין תקשורת עם השירות' : error?.detail || error?.message;
    return (
        <div className="error-box" role="alert">
            לא ניתן לטעון את {what}: {detail}
            {onRetry && <> · <button className="btn" onClick={onRetry}>נסה שוב</button></>}
        </div>
    );
}

// מידע שה-Backend לא מספק כרגע – מוצג במפורש, לא ממציאים
export const Unavailable = ({ children }) => <div className="unavailable">{children}</div>;

export function Drawer({ title, onClose, children, actions }) {
    return (
        <>
            <div className="drawer-back" onClick={onClose} />
            <aside className="drawer" role="dialog" aria-label={title}>
                <header>
                    <h3>{title}</h3>
                    {actions}
                    <button className="btn ghost" onClick={onClose} aria-label="סגירה"><X size={16} /></button>
                </header>
                <div className="body">{children}</div>
            </aside>
        </>
    );
}

export function KeyValue({ rows }) {
    return (
        <dl className="kv">
            {rows.filter(Boolean).map(([k, v]) => (
                <FragmentRow key={k} k={k} v={v} />
            ))}
        </dl>
    );
}
const FragmentRow = ({ k, v }) => (<><dt>{k}</dt><dd>{v ?? '—'}</dd></>);

export function BarList({ rows, color, format = v => v }) {
    const max = Math.max(1, ...rows.map(r => r.value));
    return (
        <div className="bar-list">
            {rows.map(r => (
                <div className="bar-row" key={r.key} title={`${r.label}: ${format(r.value)}`}>
                    <span>{r.icon}{r.label}</span>
                    <div className="track"><div className="fill" style={{ width: `${(100 * r.value) / max}%`, '--c': r.color || color }} /></div>
                    <span className="val">{format(r.value)}</span>
                </div>
            ))}
        </div>
    );
}
