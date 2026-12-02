import { createContext, useContext } from 'react';

// פתיחת פאנל האירוע מכל מסך: openEvent(event_id)
export const EventDrawerContext = createContext(() => {});
export const useOpenEvent = () => useContext(EventDrawerContext);
