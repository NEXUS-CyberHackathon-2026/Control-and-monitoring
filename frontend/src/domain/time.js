// עזרי זמן לגרפים. טווחי זמן יחסיים נמדדים מהאירוע האחרון שהתקבל (לא משעון המחשב),
// כדי שגם נתונים מוקלטים/מואצים יוצגו נכון.
export const RANGES = [
    { value: '5', label: '5 דק\'' }, { value: '15', label: '15 דק\'' }, { value: '60', label: 'שעה' }, { value: '', label: 'הכל' },
];

export function latestTime(events) {
    let max = 0;
    for (const e of events) {
        const t = Date.parse(e.time);
        if (t > max) max = t;
    }
    return max || null;
}

export function withinRange(t, rangeMinutes, reference) {
    if (!rangeMinutes || !reference) return true;
    return Date.parse(t) >= reference - Number(rangeMinutes) * 60000;
}

// הצמדת זמן לנקודה הקרובה בסדרה (ל-ReferenceLine על ציר קטגוריות)
export function snapToRow(rows, t) {
    if (!t || !rows?.length) return null;
    const target = Date.parse(t);
    let best = null, bestDiff = Infinity;
    for (const r of rows) {
        const diff = Math.abs(Date.parse(r.t) - target);
        if (diff < bestDiff) [best, bestDiff] = [r.t, diff];
    }
    return best;
}

// דליים של דקה מרשימת פריטים: {t, [key]: count}
export function bucketize(items, getTime, getKey, keys, bucketMs = 60000) {
    const map = new Map();
    for (const item of items) {
        const t = Date.parse(getTime(item));
        if (Number.isNaN(t)) continue;
        const b = Math.floor(t / bucketMs) * bucketMs;
        if (!map.has(b)) map.set(b, Object.fromEntries(keys.map(k => [k, 0])));
        const key = getKey(item);
        if (key in map.get(b)) map.get(b)[key] += 1;
    }
    return [...map.entries()].sort((a, b) => a[0] - b[0])
        .map(([b, counts]) => ({ t: new Date(b).toISOString().replace('.000', ''), ...counts }));
}
