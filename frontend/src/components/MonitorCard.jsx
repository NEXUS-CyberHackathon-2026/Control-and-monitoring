import {
    LineChart,
    Line,
    YAxis,
    CartesianGrid,
    ResponsiveContainer
} from 'recharts';

import {
    Server,
    TrafficCone,
    Cctv,
    Monitor,
    Car,
    Ambulance,
    Activity
} from 'lucide-react';

const icons = {
    mgmt_server: Server,
    traffic_light: TrafficCone,
    camera: Cctv,
    smart_sign: Monitor,
    parking_sensor: Car,
    emergency_priority: Ambulance
};

const statuses = {
    normal: {
        color: '#38bdf8',
        label: 'לא זוהתה פגיעה'
    },
    entry: {
        color: '#fbbf24',
        label: 'נקודת חדירה'
    },
    affected: {
        color: '#f87171',
        label: 'רכיב שנפגע'
    }
};

export default function MonitorCard({
    asset,
    points = [],
    status = 'normal'
}) {
    const Icon = icons[asset.type] || Activity;
    const config = statuses[status] || statuses.normal;

    return (
        <section
            className={`monitor-card monitor-${status}`}
            style={{ '--monitor-color': config.color }}
        >
            <div className="monitor-header">
                <Icon size={24} color={config.color} />

                <div>
                    <h3>{asset.name}</h3>
                    <span>{asset.component_id}</span>
                </div>
            </div>

            <div className="monitor-chart" dir="ltr">
                <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={points}>
                        <CartesianGrid
                            stroke="#233b52"
                            strokeDasharray="3 5"
                            vertical={false}
                        />

                        <YAxis domain={[0, 100]} hide />

                        <Line
                            type="linear"
                            dataKey="value"
                            stroke={config.color}
                            strokeWidth={2}
                            dot={points.length === 1}
                            isAnimationActive={false}
                        />
                    </LineChart>
                </ResponsiveContainer>
            </div>

            <div
                className="monitor-footer"
                style={{ color: config.color }}
            >
                <span
                    className="monitor-dot"
                    style={{ backgroundColor: config.color }}
                />

                {points.length > 0
                    ? config.label
                    : 'ממתין לנתונים'}
            </div>

        </section>
    );
}