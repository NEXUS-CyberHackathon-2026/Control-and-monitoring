// פס קבוע ובולט: כל מה שמוצג במסך הזה הוא נתוני דמו מומצאים, לא נתוני המערכת.
export default function DemoBanner() {
    return (
        <div role="alert" style={{
            position: 'sticky', top: 0, zIndex: 1000, background: '#f2a600', color: '#0b0b0b',
            fontWeight: 700, textAlign: 'center', padding: '8px 12px', letterSpacing: 1,
        }}>
            DEMO · מצב הדגמה – הנתונים במסך הזה מומצאים ואינם מגיעים מהמערכת.
            {' '}<a href={window.location.pathname} style={{ color: '#0b0b0b' }}>מעבר לנתונים אמיתיים</a>
        </div>
    )
}
