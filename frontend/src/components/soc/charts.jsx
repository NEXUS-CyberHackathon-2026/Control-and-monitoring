// עטיפות Recharts: tooltip בעברית, ציר זמן, זום וטווח (Brush), ולחיצה על נקודה.
import {
    Area, Bar, BarChart, Brush, CartesianGrid, ComposedChart, Line, ReferenceLine, ResponsiveContainer, Scatter,
    Tooltip, XAxis, YAxis,
} from 'recharts';

import { fmtDateTime, fmtNum, fmtTime } from '../../domain/format';
import { Legend } from './ui';

const axisProps = { stroke: 'var(--grid)', tickLine: false };

export function ChartTip({ active, payload, label, series, formatValue = fmtNum, extra }) {
    if (!active || !payload?.length) return null;
    const row = payload[0].payload;
    return (
        <div className="tip">
            <b>{fmtDateTime(label ?? row.t)}</b>
            {series.map(s => (
                <div className="row" key={s.key}>
                    <span><span className="sw" style={{ '--c': s.color }} />{s.label}</span>
                    <b>{formatValue(row[s.key] ?? 0)}</b>
                </div>
            ))}
            {extra?.(row)}
        </div>
    );
}

// ציר X: מחרוזות זמן ISO כקטגוריות (הנתונים כבר בדליים קבועים)
const timeAxis = () => (
    <XAxis dataKey="t" {...axisProps} tickFormatter={t => fmtTime(t, { seconds: false })} minTickGap={40}
        interval="preserveStartEnd" reversed={false} height={22} />
);

export function StackedBarsChart({ rows, series, height = 230, onClickTime, brush = true, focusTime }) {
    return (
        <>
            <Legend items={series.map(s => ({ label: s.label, color: s.color }))} />
            <div className="chart" style={{ height }}>
                <ResponsiveContainer>
                    <BarChart data={rows} barCategoryGap={1} onClick={e => onClickTime && e?.activeLabel && onClickTime(e.activeLabel)}>
                        <CartesianGrid vertical={false} />
                        {timeAxis()}
                        <YAxis {...axisProps} width={42} allowDecimals={false} tickFormatter={v => fmtNum(v)} />
                        <Tooltip content={<ChartTip series={series} />} cursor={{ fill: 'rgba(148,163,184,.08)' }} />
                        {series.map(s => <Bar key={s.key} dataKey={s.key} stackId="a" fill={s.color} isAnimationActive={false} />)}
                        {focusTime && <ReferenceLine x={focusTime} stroke="var(--accent)" strokeDasharray="4 3" />}
                        {brush && rows.length > 30 && <Brush dataKey="t" height={18} stroke="var(--text-3)" fill="var(--surface-2)"
                            tickFormatter={t => fmtTime(t, { seconds: false })} />}
                    </BarChart>
                </ResponsiveContainer>
            </div>
        </>
    );
}

export function LinesChart({ rows, series, height = 220, onClickTime, brush = true, formatValue = fmtNum, focusTime }) {
    return (
        <>
            {series.length > 1 && <Legend items={series.map(s => ({ label: s.label, color: s.color, shape: 'line' }))} />}
            <div className="chart" style={{ height }}>
                <ResponsiveContainer>
                    <ComposedChart data={rows} onClick={e => onClickTime && e?.activeLabel && onClickTime(e.activeLabel)}>
                        <CartesianGrid vertical={false} />
                        {timeAxis()}
                        <YAxis {...axisProps} width={46} tickFormatter={v => formatValue(v)} />
                        <Tooltip content={<ChartTip series={series} formatValue={formatValue} />} />
                        {series.map(s => <Line key={s.key} dataKey={s.key} stroke={s.color} strokeWidth={2} dot={false}
                            type="monotone" isAnimationActive={false} />)}
                        {focusTime && <ReferenceLine x={focusTime} stroke="var(--accent)" strokeDasharray="4 3" />}
                        {brush && rows.length > 30 && <Brush dataKey="t" height={18} stroke="var(--text-3)" fill="var(--surface-2)"
                            tickFormatter={t => fmtTime(t, { seconds: false })} />}
                    </ComposedChart>
                </ResponsiveContainer>
            </div>
        </>
    );
}

// EWMA control chart: ערך בפועל + פס צפוי (lower..upper) + נקודות חריגה. לחיצה על נקודה → האירוע שגרם לה.
export function ControlChart({ points, unit = '', height = 280, onPointClick, focusTime, label }) {
    const rows = points.map(p => ({ ...p, band: [p.lower, p.upper], anomalyV: p.anomaly ? p.v : null }));
    const series = [{ key: 'v', label: label || 'ערך', color: 'var(--series-1)' }, { key: 'expected', label: 'צפוי (EWMA)', color: 'var(--text-2)' }];
    return (
        <>
            <Legend items={[
                { label: `${label || 'ערך'}${unit ? ` (${unit})` : ''}`, color: 'var(--series-1)', shape: 'line' },
                { label: 'צפוי (EWMA)', color: 'var(--text-2)', shape: 'line' },
                { label: 'טווח תקין (±σ·סף)', shape: 'band' },
                { label: `⚠ חריגה (${points.filter(p => p.anomaly).length})`, color: 'var(--st-anomaly)', shape: 'dot' },
            ]} />
            <div className="chart" style={{ height }}>
                <ResponsiveContainer>
                    <ComposedChart data={rows} onClick={e => {
                        const row = e?.activePayload?.[0]?.payload;
                        if (row && onPointClick) onPointClick(row);
                    }}>
                        <CartesianGrid vertical={false} />
                        {timeAxis()}
                        <YAxis {...axisProps} width={50} tickFormatter={v => fmtNum(v)} domain={['auto', 'auto']} />
                        <Tooltip content={<ChartTip series={series} extra={row => (
                            <>
                                <div className="row"><span>טווח תקין</span><b>{fmtNum(row.lower)} – {fmtNum(row.upper)}</b></div>
                                {row.anomaly && <div className="row"><span>⚠ חריגה</span><b>מחוץ לטווח</b></div>}
                                {row.event_id && <div className="row muted"><span>אירוע</span><span className="mono">{row.event_id}</span></div>}
                            </>
                        )} />} />
                        <Area dataKey="band" fill="var(--text-2)" fillOpacity={0.16} stroke="none" isAnimationActive={false} />
                        <Line dataKey="expected" stroke="var(--text-2)" strokeDasharray="4 3" strokeWidth={1.5} dot={false} isAnimationActive={false} />
                        <Line dataKey="v" stroke="var(--series-1)" strokeWidth={2} dot={false} isAnimationActive={false} />
                        <Scatter dataKey="anomalyV" fill="var(--st-anomaly)" stroke="var(--surface)" strokeWidth={2} isAnimationActive={false} />
                        {focusTime && <ReferenceLine x={focusTime} stroke="var(--accent)" strokeDasharray="4 3" />}
                        {rows.length > 30 && <Brush dataKey="t" height={18} stroke="var(--text-3)" fill="var(--surface-2)"
                            tickFormatter={t => fmtTime(t, { seconds: false })} />}
                    </ComposedChart>
                </ResponsiveContainer>
            </div>
        </>
    );
}
