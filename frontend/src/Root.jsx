import { Suspense, lazy } from 'react'

import SocApp from './SocApp.jsx'

// מצב הדגמה רק במפורש: ?demo=1. ברירת המחדל תמיד נתוני Backend אמיתיים – אין נפילה שקטה לנתוני דמו.
// קוד הדמו נטען בנפרד (lazy), כך שהאפליקציה האמיתית לא כוללת אותו.
const DemoEntry = lazy(() => import('./demo/DemoEntry.jsx'))

export default function Root() {
    const demo = new URLSearchParams(window.location.search).get('demo') === '1'
    return demo ? <Suspense fallback={null}><DemoEntry /></Suspense> : <SocApp />
}
