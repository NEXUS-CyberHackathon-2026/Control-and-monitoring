// טקסט שמוקלד אות אחרי אות (כמו בהדמיה)
import { useEffect, useState } from 'react';

export default function Typed({ text = '', ms = 18 }) {
    const [st, setSt] = useState({ text, n: 0 });
    const n = st.text === text ? st.n : 0;   // טקסט חדש → מתחילים מההתחלה
    useEffect(() => {
        const t = setInterval(() => setSt(s => {
            const cur = s.text === text ? s.n : 0;
            if (cur >= text.length) { clearInterval(t); return s; }
            return { text, n: cur + 1 };
        }), ms);
        return () => clearInterval(t);
    }, [text, ms]);
    return <>{text.slice(0, n)}</>;
}
