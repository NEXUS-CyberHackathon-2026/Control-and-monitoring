import { createContext, useContext } from 'react';

export const SocContext = createContext(null);

export function useSoc() {
    const value = useContext(SocContext);
    if (!value) throw new Error('useSoc must be used inside <SocDataProvider>');
    return value;
}
