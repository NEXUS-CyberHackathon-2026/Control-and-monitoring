
import { assets } from '../data/assets';

let eventCounter = 0;

export function createMockEvent() {
    const asset = assets[Math.floor(Math.random() * assets.length)];

    const time = new Date().toISOString();

    const random = Math.random();

    let value = 45 + Math.random() * 10;

    if (random < 0.05) {
        value = 90 + Math.random() * 10;
    } else if (random < 0.10) {
        value = Math.random() * 10;
    }

    return {
        type: 'event',
        incident_id: null,
        time: time,
        data: {
            event_id: `mock-${++eventCounter}`,
            time: time,
            source: 'city_system',
            component_id: asset.component_id,
            event_type: 'MOCK_EVENT',
            actor: asset.component_id,
            details: {}
        },
        mockValue: Math.round(value)
    };
}
