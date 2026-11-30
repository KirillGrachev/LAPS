import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';

import { ConfirmDialog } from '../ConfirmDialog';

afterEach(cleanup);

describe('ConfirmDialog: доступность', () => {
    it('объявлен как modal dialog и закрывается Escape', () => {
        const onCancel = vi.fn();
        render(
            <ConfirmDialog
                open
                title="Удалить?"
                message="Действие необратимо"
                confirmLabel="Удалить"
                cancelLabel="Отмена"
                onConfirm={() => undefined}
                onCancel={onCancel}
            />,
        );

        expect(screen.getByRole('dialog').getAttribute('aria-modal')).toBe('true');
        fireEvent.keyDown(document, { key: 'Escape' });
        expect(onCancel).toHaveBeenCalledTimes(1);
    });
});
