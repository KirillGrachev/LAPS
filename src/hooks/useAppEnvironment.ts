import { useEffect, useState } from 'react';
import type { AppEnvironment } from '../types';
import { tauriInvoke } from '../lib/ipc';

/** Module-level cache: environment never changes during a session. */
let cached: AppEnvironment | null = null;
let inflight: Promise<AppEnvironment> | null = null;

function fetchEnvironment(): Promise<AppEnvironment> {
    if (cached) return Promise.resolve(cached);
    if (!inflight) {
        inflight = tauriInvoke<AppEnvironment>('app_environment')
            .then((env) => {
                cached = env;
                return env;
            })
            .catch((err) => {
                console.warn('app_environment недоступно:', err);
                inflight = null;
                throw err;
            });
    }
    return inflight;
}

/** Environment details: version, platform, current Windows session. */
export function useAppEnvironment(): AppEnvironment | null {
    const [env, setEnv] = useState<AppEnvironment | null>(cached);

    useEffect(() => {
        if (cached) {
            setEnv(cached);
            return;
        }
        let cancelled = false;
        fetchEnvironment()
            .then((value) => {
                if (!cancelled) setEnv(value);
            })
            .catch(() => {
                /* browser mode: mocks already provided values */
            });
        return () => {
            cancelled = true;
        };
    }, []);

    return env;
}
