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

    it('фокус остаётся внутри диалога при смене busy, а Escape блокируется', () => {
        const onCancel = vi.fn();
        const props = {
            open: true,
            title: 'Удалить?',
            message: 'Действие необратимо',
            confirmLabel: 'Удалить',
            cancelLabel: 'Отмена',
            onConfirm: () => undefined,
            onCancel,
        };
        const { rerender } = render(<ConfirmDialog {...props} />);

        const dialog = screen.getByRole('dialog');
        screen.getByRole('button', { name: 'Удалить' }).focus();

        rerender(<ConfirmDialog {...props} busy />);

        expect(dialog.contains(document.activeElement)).toBe(true);
        fireEvent.keyDown(document, { key: 'Escape' });
        expect(onCancel).not.toHaveBeenCalled();
    });
});
