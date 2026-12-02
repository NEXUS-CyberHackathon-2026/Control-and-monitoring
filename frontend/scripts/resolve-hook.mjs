// Vite מאפשר import בלי סיומת (./x); Node לא. ה-hook הזה מוסיף .js כשצריך – לבדיקות ולסקריפטים ב-Node בלבד.
import { registerHooks } from 'node:module';

registerHooks({
    resolve(specifier, context, next) {
        try {
            return next(specifier, context);
        } catch (error) {
            if (specifier.startsWith('.') && !/\.(m?js|jsx)$/.test(specifier)) return next(`${specifier}.js`, context);
            throw error;
        }
    },
});
