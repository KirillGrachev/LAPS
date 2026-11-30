import { describe, expect, it } from 'vitest';

import { mockInvoke, mockResetSession, setMockTestMode } from '../mockIpc';
import type { SessionInfo } from '../../types';

describe('mockIpc: вход в тестовом режиме', () => {
    it('пускает с пустыми учётными данными', async () => {
        mockResetSession();
        setMockTestMode(true);

        const session = await mockInvoke<SessionInfo>('login', {
            account: '',
            password: '',
            sso: false,
        });

        expect(session.actor).toContain('MOCK');
        expect(session.integrated).toBe(false);
    });

    it('в обычном режиме требует учётную запись', async () => {
        mockResetSession();
        setMockTestMode(false);

        await expect(mockInvoke('login', { account: '', password: '', sso: false })).rejects.toMatchObject({
            code: 'VALIDATION',
        });
    });
});
