import { createContext, useContext } from 'react';

export const AnomalyContext = createContext(null);

export function useAnomalies() {
    const value = useContext(AnomalyContext);
    if (!value) throw new Error('useAnomalies must be used inside <AnomalyProvider>');
    return value;
}
