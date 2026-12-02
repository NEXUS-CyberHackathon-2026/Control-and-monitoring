// מפה עירונית בסגנון Waze (מההדמיה), עם הרכיבים האמיתיים מ-assets.json.
// אדום = רכיב בתקרית פתוחה / לא תקין; קשתות = מנקודת הכניסה לרכיבים שנפגעו (אחרי המחקר)
import { useEffect, useMemo, useRef, useState } from 'react';
import { assets } from '../data/assets';

const W = 1000, H = 560;

function buildStaticMap() {
    let seed = 7;
    const rnd = () => (seed = (seed * 9301 + 49297) % 233280) / 233280;
    const hoods = [
        { c: 'M-20 -20 L520 -20 C 470 120, 430 230, 300 300 L-20 360 Z', a: -12, st: 34 },
        { c: 'M520 -20 L1020 -20 L1020 300 C 820 330, 660 300, 560 230 C 500 170, 500 80, 520 -20 Z', a: 18, st: 38 },
        { c: 'M-20 360 L300 300 C 430 230, 470 160, 560 230 C 660 300, 820 330, 1020 300 L1020 600 L-20 600 Z', a: 4, st: 36 },
    ];
    let defs = '', streets = '';
    hoods.forEach((h, i) => {
        defs += `<clipPath id="hc${i}"><path d="${h.c}"/></clipPath>`;
        let d = '';
        for (let t = -700; t < 1700; t += h.st + rnd() * 10) d += `M${t} -400 L${t} 1000 `;
        for (let t = -400; t < 1000; t += h.st * 1.4 + rnd() * 14) d += `M-700 ${t} L1700 ${t} `;
        streets += `<g clip-path="url(#hc${i})"><g transform="rotate(${h.a} 500 280)"><path d="${d}" stroke="#dcd8cf" stroke-width="7" fill="none"/><path d="${d}" stroke="#fff" stroke-width="4.5" fill="none"/></g></g>`;
    });
    const mains = ['M-20 300 C 200 280, 330 240, 430 180 S 620 60, 1020 40', 'M560 230 C 660 300, 820 330, 1020 300', 'M300 -20 C 320 120, 330 220, 300 300 S 240 470, 260 600', 'M560 230 C 600 330, 640 450, 700 600'];
    const hwy = 'M-20 520 C 200 470, 380 430, 520 360 S 800 160, 1020 130';
    const routes = [hwy, ...mains];
    defs += routes.map((d, i) => `<path id="rt${i}" d="${d}"/>`).join('');
    const cars = [];
    for (let i = 0; i < 22; i++) {
        const r = i % routes.length, dur = (r === 0 ? 7 : 11) + rnd() * 8, rev = i % 3 === 0;
        cars.push(`<circle r="${r === 0 ? 5 : 4}" fill="${r === 0 ? '#2f80ed' : '#33ccff'}" stroke="#fff" stroke-width="1.5"><animateMotion dur="${dur.toFixed(1)}s" begin="-${(rnd() * dur).toFixed(1)}s" repeatCount="indefinite" keyPoints="${rev ? '1;0' : '0;1'}" keyTimes="0;1" calcMode="linear"><mpath href="#rt${r}"/></animateMotion></circle>`);
    }
    const parks = [[90, 60, 90, 60], [700, 400, 110, 70], [820, 190, 70, 50]].map(([x, y, w, h]) => `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="22" fill="#cfe8c4"/>`).join('');
    const others = [[150, 120], [260, 420], [820, 140], [880, 300], [720, 480], [200, 280], [340, 500], [900, 250], [760, 300], [110, 460], [520, 140], [640, 520], [300, 140], [820, 500], [420, 460], [960, 90], [60, 200], [700, 70], [680, 330], [240, 60]];
    const pin = (x, y, i) => `<g class="pin" style="animation-delay:${.4 + i * .04}s"><g transform="translate(${x},${y})"><circle r="11" cy="2" fill="#000" opacity=".1"/><circle r="9" fill="#fff" stroke="#8c8a8b" stroke-width="1.8"/><circle r="3" fill="#8c8a8b"/></g></g>`;
    return `<defs>${defs}</defs><rect width="${W}" height="${H}" fill="#f2f0eb"/>${parks}
  <path d="M640 -20 C 600 60, 680 120, 640 200 S 560 300, 600 380 S 760 470, 1020 450 L1020 480 C 760 500, 570 410, 570 380 S 620 280, 610 200 S 570 60, 610 -20 Z" fill="#b9dcf0"/>
  ${streets}
  ${mains.map(d => `<path d="${d}" stroke="#cfcac0" stroke-width="13" fill="none" stroke-linecap="round"/>`).join('')}
  ${mains.map(d => `<path d="${d}" stroke="#fff" stroke-width="10" fill="none" stroke-linecap="round"/>`).join('')}
  <path d="${hwy}" stroke="#e0a800" stroke-width="16" fill="none" stroke-linecap="round"/><path d="${hwy}" stroke="#ffd34d" stroke-width="12" fill="none" stroke-linecap="round"/>
  <g>${cars.join('')}</g>
  ${others.map((p, i) => pin(p[0], p[1], i)).join('')}`;
}

// הגדלה/הקטנה: גלגלת העכבר או הכפתורים; הזזה: גרירה עם העכבר
const MIN_W = 220;
const clampView = v => {
    const w = Math.min(W, Math.max(MIN_W, v.w)), h = w * H / W;
    return { w, x: Math.min(W - w, Math.max(0, v.x)), y: Math.min(H - h, Math.max(0, v.y)) };
};

// נקודה על המסך → קואורדינטות של המפה
const toMap = (svg, cx, cy) => {
    const pt = svg.createSVGPoint();
    pt.x = cx; pt.y = cy;
    return pt.matrixTransform(svg.getScreenCTM().inverse());
};
// הגדלה סביב נקודה p (או סביב מרכז התצוגה)
const zoomView = (v, factor, p) => {
    const c = p || { x: v.x + v.w / 2, y: v.y + v.w * H / W / 2 };
    const w = Math.min(W, Math.max(MIN_W, v.w * factor)), k = w / v.w;
    return clampView({ w, x: c.x - (c.x - v.x) * k, y: c.y - (c.y - v.y) * k });
};

export default function CityMap({ hot = [], arcs = [] }) {
    const base = useMemo(() => buildStaticMap(), []);
    const pos = Object.fromEntries(assets.map(a => [a.component_id, a.map]));
    const svgRef = useRef(null);
    const [view, setView] = useState({ x: 0, y: 0, w: W });
    const drag = useRef(null);

    const zoom = factor => setView(v => zoomView(v, factor, null));

    // מעבר חלק (0.5 שנייה) לתצוגה חדשה – למשל לרכיב פגוע
    const anim = useRef(0);
    const flyTo = target => {
        cancelAnimationFrame(anim.current);
        const from = view;
        let t0 = null;
        const step = t => {
            if (t0 === null) t0 = t;
            const p = Math.min(1, (t - t0) / 500), e = 1 - (1 - p) ** 3;
            setView({ x: from.x + (target.x - from.x) * e, y: from.y + (target.y - from.y) * e, w: from.w + (target.w - from.w) * e });
            if (p < 1) anim.current = requestAnimationFrame(step);
        };
        anim.current = requestAnimationFrame(step);
    };
    const focusOn = id => {
        const [x, y] = pos[id], w = 360;
        flyTo(clampView({ w, x: x - w / 2, y: y - (w * H / W) / 2 }));
    };

    // גלגלת: listener לא פסיבי כדי שהדף עצמו לא יגלול
    useEffect(() => {
        const svg = svgRef.current;
        const onWheel = e => {
            e.preventDefault();
            const p = toMap(svg, e.clientX, e.clientY);
            setView(v => zoomView(v, e.deltaY > 0 ? 1.15 : 1 / 1.15, p));
        };
        svg.addEventListener('wheel', onWheel, { passive: false });
        return () => svg.removeEventListener('wheel', onWheel);
    }, []);

    const onPointerDown = e => {
        svgRef.current.setPointerCapture(e.pointerId);
        drag.current = { cx: e.clientX, cy: e.clientY, view, upp: 1 / svgRef.current.getScreenCTM().a };
    };
    const onPointerMove = e => {
        const d = drag.current;
        if (!d) return;
        setView(clampView({ w: d.view.w, x: d.view.x - (e.clientX - d.cx) * d.upp, y: d.view.y - (e.clientY - d.cy) * d.upp }));
    };
    const onPointerUp = () => { drag.current = null; };

    return (
        <div className="card" id="map">
            <div id="mapin">
                <div className="chip t">מפה עירונית</div>
                {hot.length > 0 && (
                    <div className="hotnav">
                        <span>רכיבים פגועים:</span>
                        {hot.map(id => <button key={id} onClick={() => focusOn(id)}>{id}</button>)}
                    </div>
                )}
                <div className="zoombtns">
                    <button onClick={() => zoom(1 / 1.4)} title="הגדלה">+</button>
                    <button onClick={() => zoom(1.4)} title="הקטנה">−</button>
                    <button onClick={() => flyTo({ x: 0, y: 0, w: W })} title="כל המפה">⟲</button>
                </div>
                <svg id="mapsvg" ref={svgRef} viewBox={`${view.x} ${view.y} ${view.w} ${view.w * H / W}`} preserveAspectRatio="xMidYMid slice"
                    onPointerDown={onPointerDown} onPointerMove={onPointerMove} onPointerUp={onPointerUp} onPointerCancel={onPointerUp}
                    style={{ touchAction: 'none' }}>
                    <g dangerouslySetInnerHTML={{ __html: base }} />
                    <g id="arcs">
                        {arcs.filter(([a, b]) => pos[a] && pos[b]).map(([a, b]) => {
                            const [x1, y1] = pos[a], [x2, y2] = pos[b];
                            return <path key={a + b} className="arc" d={`M${x1} ${y1} Q${(x1 + x2) / 2} ${(y1 + y2) / 2 - 55} ${x2} ${y2}`} />;
                        })}
                    </g>
                    <g id="reddots">
                        {assets.map(({ component_id: id, map: [x, y] }) => hot.includes(id) ? (
                            <g key={id}>
                                <g transform={`translate(${x},${y})`}>
                                    <circle className="ring" r="10" fill="none" stroke="#ff1a1a" strokeWidth="2.5" />
                                    <circle className="ring" style={{ animationDelay: '.75s' }} r="10" fill="none" stroke="#ff1a1a" strokeWidth="2" />
                                    <g className="redpin"><circle r="10" fill="#ff1a1a" stroke="#fff" strokeWidth="3" /></g>
                                </g>
                                <text className="mlbl" direction="ltr" x={x + 16} y={y + 5}>{id}</text>
                            </g>
                        ) : (
                            <g key={id} transform={`translate(${x},${y})`}>
                                <circle r="11" cy="2" fill="#000" opacity=".1" />
                                <circle r="9" fill="#fff" stroke="#b5245e" strokeWidth="2.2" />
                                <circle r="3.5" fill="#b5245e" />
                                <title>{id}</title>
                            </g>
                        ))}
                    </g>
                </svg>
            </div>
        </div>
    );
}
