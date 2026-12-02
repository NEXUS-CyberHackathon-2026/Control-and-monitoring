// רכיבי העיר (לפי assets.json) + שם בעברית ומיקום על המפה (קואורדינטות של ה-SVG, 1000x560)
export const assets = [
    { component_id: 'mgmt-01', name: 'שרת ניהול עירוני', type: 'mgmt_server', zone: 'core', map: [590, 260] },
    { component_id: 'tc-01', name: 'בקר רמזור – צומת הרצל', type: 'traffic_light', zone: 'A', map: [470, 330] },
    { component_id: 'cam-01', name: 'מצלמת תנועה – אזור A', type: 'camera', zone: 'A', map: [560, 420] },
    { component_id: 'vms-01', name: 'שלט אלקטרוני – רח׳ הרצל', type: 'smart_sign', zone: 'A', map: [380, 240] },
    { component_id: 'pk-01', name: 'חיישן חניה – אזור B', type: 'parking_sensor', zone: 'B', map: [820, 380] },
    { component_id: 'prio-01', name: 'תיעדוף רכבי חירום', type: 'emergency_priority', zone: 'A', map: [400, 400] },
];

export const assetById = Object.fromEntries(assets.map(a => [a.component_id, a]));
export const nameOf = id => assetById[id]?.name || id;
