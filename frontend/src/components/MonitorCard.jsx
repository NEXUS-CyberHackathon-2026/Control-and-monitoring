// גרף חי לכל מקור נתונים (כרטיס "g" בהדמיה). הנקודה החדשה משמאל, נקודה אדומה = אירוע שהזיהוי סימן
import { useEffect, useRef, useState } from 'react';
import { POINTS } from '../hooks/useNexus';

const cssVar = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();

export default function MonitorCard({ graph, points, tick = 0, delay = 0 }) {
    const ref = useRef(null);
    const [size, setSize] = useState({ W: 0, H: 0 });

    useEffect(() => {
        const ro = new ResizeObserver(() => {
            const s = ref.current;
            if (s) setSize({ W: s.clientWidth, H: s.clientHeight });
        });
        ro.observe(ref.current);
        return () => ro.disconnect();
    }, []);

    const { W, H } = size;
    const alert = points.some(p => p.a);
    let body = null;
    if (W) {
        const pb = 3, col = cssVar(graph.c);
        const max = Math.max(4, ...points.map(p => p.v)) * 1.25;
        const dx = (W - 8) / (POINTS - 2);
        const x = i => 4 + i * dx, y = v => H - pb - (v / max) * (H - pb - 10);
        const P = points.map((p, i) => [x(i), y(p.v)]);
        let d = `M${P[0][0]},${P[0][1]}`;
        for (let i = 1; i < P.length; i++) {
            const mx = (P[i - 1][0] + P[i][0]) / 2, my = (P[i - 1][1] + P[i][1]) / 2;
            d += ` Q${P[i - 1][0]},${P[i - 1][1]} ${mx},${my}`;
        }
        const L = P.at(-1);
        d += ` L${L[0]},${L[1]}`;
        const area = d + ` L${L[0]},${H} L${P[0][0]},${H} Z`;
        body = (
            <>
                <defs>
                    <linearGradient id={`gr-${graph.k}`} x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0" stopColor={col} stopOpacity=".45" />
                        <stop offset="1" stopColor={col} stopOpacity="0" />
                    </linearGradient>
                </defs>
                <rect width={W} height={H} fill="#ffffff2e" />
                {[.33, .66].map(f => <line key={f} x1="0" x2={W} y1={H * f} y2={H * f} stroke="#00000018" strokeDasharray="3 5" />)}
                {/* key מתחלף כל שנייה → הגרף "זז" צעד אחד ימינה כמו בהדמיה */}
                <g key={tick} className="mv" style={{ '--dx': `${-dx}px` }}>
                    <path d={area} fill={`url(#gr-${graph.k})`} />
                    <path d={d} fill="none" stroke={col} strokeWidth="2.8" strokeLinecap="round" />
                    {points.map((p, i) => p.a ? <circle key={i} cx={x(i)} cy={y(p.v)} r="4.5" fill="#ff1a1a" stroke="#fff" strokeWidth="1.8" /> : null)}
                    <circle className="ring" cx={P[0][0]} cy={P[0][1]} r="4" fill="none" stroke={col} strokeWidth="2" />
                    <circle cx={P[0][0]} cy={P[0][1]} r="4" fill={col} stroke="#fff" strokeWidth="1.5" />
                </g>
            </>
        );
    }

    return (
        <div className={`card g pop${alert ? ' alert' : ''}`} style={{ '--d': `${delay}s`, '--gc': `var(${graph.c})` }}>
            <span className="t">{graph.n}</span>
            <svg ref={ref}>{body}</svg>
            <small>X: זמן · Y: אירועים בשנייה</small>
        </div>
    );
}
