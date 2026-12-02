import { useMemo } from 'react';

import { anomalyAlerts, incidentAlerts, sortAlerts } from '../domain/alerts';
import { useAnomalies } from '../store/anomalyContext';
import { incidentsList } from '../store/selectors';
import { useSoc } from '../store/socContext';

export function useAlerts() {
    const { state } = useSoc();
    const { anomalies, read, markRead } = useAnomalies();
    const alerts = useMemo(() => sortAlerts([
        ...incidentAlerts(incidentsList(state)),
        ...anomalyAlerts(anomalies.data),
    ]).map(a => ({ ...a, read: read.has(a.id) })), [state, anomalies.data, read]);
    return { alerts, markRead, anomaliesStatus: anomalies };
}
