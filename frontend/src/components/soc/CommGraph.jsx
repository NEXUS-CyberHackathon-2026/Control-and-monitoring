// גרף תקשורת בין רכיבים (SVG, בלי ספרייה): רכיבים במעגל פנימי, כתובות חיצוניות/לא מוכרות בחוץ.
// עובי קשת = מספר חיבורים. אפור = זרימה שגרתית ידועה; כתום מקווקו = לא שגרתית; ✕ = חיבורים שנכשלו.
import { useState } from 'react';

import { fmtNum } from '../../domain/format';
import { componentShortName } from '../../domain/labels';
import { LEVELS } from '../../domain/status';
import { Legend } from './ui';

export default function CommGraph({ graph, height = 380, onSelect }) {
    const [hover, setHover] = useState(null);
    const W = 760, H = height, cx = W / 2, cy = H / 2;
    const comps = graph.nodes.filter(n => n.kind === 'component');
    const others = graph.nodes.filter(n => n.kind !== 'component');
    const pos = {};
    comps.forEach((n, i) => {
        const a = (2 * Math.PI * i) / Math.max(comps.length, 1) - Math.PI / 2;
        pos[n.id] = [cx + 120 * Math.cos(a), cy + 120 * Math.sin(a)];
    });
    others.forEach((n, i) => {
        const a = (2 * Math.PI * i) / Math.max(others.length, 1) - Math.PI / 2 + 0.3;
        pos[n.id] = [cx + 280 * Math.cos(a), cy + (H / 2 - 30) * Math.sin(a)];
    });
    const maxCount = Math.max(1, ...graph.edges.map(e => e.count));

    return (
        <>
            <Legend items={[
                { label: 'זרימה שגרתית', color: 'var(--text-3)', shape: 'line' },
                { label: 'זרימה לא שגרתית', color: LEVELS.warning.color, shape: 'line' },
                { label: 'רכיב', color: 'var(--series-1)', shape: 'dot' },
                { label: 'IP חיצוני', color: 'var(--series-4)', shape: 'dot' },
                { label: 'IP פנימי לא מוכר', color: 'var(--series-other)', shape: 'dot' },
            ]} />
            <svg viewBox={`0 0 ${W} ${H}`} style={{ width: '100%', height, direction: 'ltr' }} role="img"
                aria-label="גרף תקשורת בין רכיבים">
                {graph.edges.map((e, i) => {
                    const a = pos[e.source], b = pos[e.target];
                    if (!a || !b) return null;
                    const strong = hover === i;
                    const color = e.known ? 'var(--text-3)' : LEVELS.warning.color;
                    return (
                        <g key={i} onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}
                            onClick={() => onSelect?.(e)} style={{ cursor: 'pointer' }}>
                            <line x1={a[0]} y1={a[1]} x2={b[0]} y2={b[1]} stroke="transparent" strokeWidth={12} />
                            <line x1={a[0]} y1={a[1]} x2={b[0]} y2={b[1]} stroke={color} strokeOpacity={strong ? 1 : 0.7}
                                strokeWidth={1 + (5 * e.count) / maxCount + (strong ? 1.5 : 0)} strokeDasharray={e.known ? '' : '5 4'}>
                                <title>{`${e.source} → ${e.target}:${e.port} · ${e.count} חיבורים · ${fmtNum(e.bytes)} בתים · ${e.failed} נכשלו${e.known ? '' : ' · לא שגרתי'}`}</title>
                            </line>
                        </g>
                    );
                })}
                {graph.nodes.map(n => {
                    const [x, y] = pos[n.id] || [0, 0];
                    const color = n.kind === 'component' ? 'var(--series-1)' : n.kind === 'external_ip' ? 'var(--series-4)' : 'var(--series-other)';
                    return (
                        <g key={n.id}>
                            <circle cx={x} cy={y} r={n.kind === 'component' ? 16 : 8} fill={color} stroke="var(--surface)" strokeWidth={2} />
                            <text x={x} y={y + (n.kind === 'component' ? 30 : 20)} textAnchor="middle" fill="var(--text-2)" fontSize="11">
                                {n.kind === 'component' ? componentShortName(n.id) : n.id}
                            </text>
                        </g>
                    );
                })}
            </svg>
            {hover != null && graph.edges[hover] && (
                <div className="note">
                    {graph.edges[hover].source} → {graph.edges[hover].target}:{graph.edges[hover].port} · {graph.edges[hover].count} חיבורים ·
                    {' '}{fmtNum(graph.edges[hover].bytes)} בתים · {graph.edges[hover].failed} נכשלו
                </div>
            )}
        </>
    );
}
