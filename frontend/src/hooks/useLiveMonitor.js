
import { useState, useEffect } from 'react';
import { assets } from '../data/assets';
import { createMockEvent } from '../data/mockStream';

const MAX_POINTS = 40;

export function useLiveMonitor() {
    const [monitors, setMonitors] = useState(() =>
        Object.fromEntries(
            assets.map(asset => [asset.component_id, []])
        )
    );

    useEffect(() => {
        const timer = setInterval(() => {
            const message = createMockEvent();
            const id = message.data.component_id;

            const point = {
                time: message.time,
                value: message.mockValue
            };

            setMonitors(previous => ({
                ...previous,
                [id]: [
                    ...previous[id],
                    point
                ].slice(-MAX_POINTS)
            }));

        }, 1000);

        return () => clearInterval(timer);
    }, []);

    return monitors;
}
