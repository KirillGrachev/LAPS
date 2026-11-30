import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { Select } from '../Select';

afterEach(cleanup);

describe('Select: клавиатура', () => {
    it('открывается ArrowDown и выбирает следующий пункт Enter', async () => {
        const user = userEvent.setup();
        const onChange = vi.fn();
        render(
            <Select
                value={15}
                options={[
                    { value: 0, label: 'Не очищать' },
                    { value: 15, label: '15 секунд' },
                    { value: 30, label: '30 секунд' },
                ]}
                onChange={onChange}
                ariaLabel="Очистка буфера"
            />,
        );

        const trigger = screen.getByRole('combobox', { name: 'Очистка буфера' });
        trigger.focus();
        await user.keyboard('{ArrowDown}');
        await user.keyboard('{Enter}');

        expect(onChange).toHaveBeenCalledWith(30);
    });

    it('закрывается Escape', async () => {
        const user = userEvent.setup();
        render(
            <Select
                value={15}
                options={[
                    { value: 15, label: '15 секунд' },
                    { value: 30, label: '30 секунд' },
                ]}
                onChange={() => undefined}
                ariaLabel="Очистка буфера"
            />,
        );

        const trigger = screen.getByRole('combobox', { name: 'Очистка буфера' });
        trigger.focus();
        await user.keyboard('{ArrowDown}');
        expect(screen.getByRole('listbox')).toBeTruthy();
        await user.keyboard('{Escape}');
        expect(screen.queryByRole('listbox')).toBeNull();
    });
});
