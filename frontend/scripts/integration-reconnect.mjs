// בדיקת אינטגרציה (Phase C) מול בקרה אמיתית: חיבור WS → ניתוק יזום → חיבור מחדש + השלמה.
// משתמש באותו קוד בדיוק כמו ה-UI: ControlSocket, controlApi, syncOnce ו-socReducer.
//
//   node scripts/integration-reconnect.mjs [controlUrl] [secondsLive] [secondsDisconnected]
// דורש שהבקרה תרוץ ושמשהו ישלח אליה אירועים בזמן הבדיקה (למשל scripts/replay_to_control.py --rate 5).
import './resolve-hook.mjs';

const control = process.argv[2] || 'http://127.0.0.1:8000';
const liveSeconds = Number(process.argv[3] || 12);
const offSeconds = Number(process.argv[4] || 12);
globalThis.NEXUS_CONTROL_BASE = control;

const { ControlSocket } = await import('../src/api/controlSocket.js');
const { controlApi } = await import('../src/api/controlApi.js');
const { syncOnce } = await import('../src/store/sync.js');
const { initialState, socReducer } = await import('../src/store/socReducer.js');

let state = initialState;
const dispatch = action => { state = socReducer(state, action); };
const getState = () => state;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);

let received = 0;
const socket = new ControlSocket(`${control.replace(/^http/, 'ws')}/ws`, {
    onMessage: message => { received += 1; dispatch({ type: 'messages', messages: [message], at: Date.now() }); },
    onOpen: async () => { dispatch({ type: 'ws', status: 'open' }); log('WS open → sync'); await syncOnce('connected', getState, dispatch); },
    onClose: () => dispatch({ type: 'ws', status: 'closed' }),
});

socket.start();
await sleep(liveSeconds * 1000);
const seqBefore = state.lastSeq;
log(`phase 1: ${received} WS messages, lastSeq=${seqBefore}, cached events=${state.events.order.length}`);

socket.stop();                                     // ניתוק יזום – בינתיים אירועים ממשיכים להגיע לבקרה
log(`disconnected for ${offSeconds}s…`);
await sleep(offSeconds * 1000);
const serverDuringGap = (await controlApi.stats()).latest_seq;
log(`server latest_seq while disconnected: ${serverDuringGap} (missed ≈ ${serverDuringGap - seqBefore})`);

received = 0;
socket.start();                                    // חיבור מחדש → onOpen → syncOnce משלים את הפער
await sleep(liveSeconds * 1000);
socket.stop();
// הזיהוי של אירוע מחושב קצת אחרי שהאירוע משודר: בודקים זיהויים רק לאירועים שהיו לפני ההמתנה
const settledSeq = (await controlApi.stats()).latest_seq;
await sleep(3000);
await syncOnce('final', getState, dispatch);       // השלמה אחרונה כדי להשוות מול השרת באותה נקודה
const stats = await controlApi.stats();

// ---- בדיקות ----
const ids = state.events.order;
const seqs = ids.map(id => state.events.byId[id].seq);
const from = state.connection.historyFromSeq;
const problems = [];
if (new Set(ids).size !== ids.length) problems.push('duplicate event ids in cache');
for (let i = 1; i < seqs.length; i++) if (seqs[i] !== seqs[i - 1] + 1) { problems.push(`seq gap/out of order at ${seqs[i - 1]}→${seqs[i]}`); break; }
if (seqs[0] !== Math.max(from, stats.latest_seq - 4999)) problems.push(`cache starts at ${seqs[0]}, expected ${from}`);
if (state.lastSeq !== stats.latest_seq) problems.push(`lastSeq ${state.lastSeq} != server ${stats.latest_seq}`);
const missingDetections = ids.filter(id => state.events.byId[id].seq <= settledSeq && !state.detections.byTrigger[id]);
if (missingDetections.length) problems.push(`${missingDetections.length} events without their detection (e.g. ${missingDetections[0]})`);
const serverIncidents = await controlApi.incidents();
if (serverIncidents.length !== Object.keys(state.incidents).length) problems.push(`incidents ${Object.keys(state.incidents).length} != server ${serverIncidents.length}`);
const gapCovered = seqs.includes(seqBefore + 1) && seqs.includes(serverDuringGap);

log(`phase 2: ${received} WS messages after reconnect`);
log(`cache: ${ids.length} events, seq ${seqs[0]}–${seqs[seqs.length - 1]} · server latest_seq ${stats.latest_seq}`);
log(`events missed during the disconnection are present: ${gapCovered}`);
log(`detections cached: ${state.detections.order.length} · incidents: ${Object.keys(state.incidents).length}`);
if (!gapCovered) problems.push('events from the disconnection window are missing');
if (problems.length) {
    console.error('FAIL:\n - ' + problems.join('\n - '));
    process.exit(1);
}
console.log('PASS: no duplicates, no gaps, every event has its detection, incidents match the server');
process.exit(0);
