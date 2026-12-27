import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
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

describe('Select: прокрутка длинного списка', () => {
    const languages = Array.from({ length: 35 }, (_, index) => ({
        value: index,
        label: `Язык ${index}`,
    }));

    it('прокрутка внутри списка не закрывает поповер и все пункты доступны', async () => {
        const user = userEvent.setup();
        const onChange = vi.fn();
        render(<Select value={0} options={languages} onChange={onChange} ariaLabel="Язык интерфейса" />);

        const trigger = screen.getByRole('combobox', { name: 'Язык интерфейса' });
        trigger.focus();
        await user.keyboard('{ArrowDown}');

        expect(screen.getAllByRole('option')).toHaveLength(35);

        fireEvent.scroll(screen.getByRole('listbox'));
        expect(screen.getByRole('listbox')).toBeTruthy();

        await user.click(screen.getAllByRole('option')[34]);
        expect(onChange).toHaveBeenCalledWith(34);
        expect(screen.queryByRole('listbox')).toBeNull();
    });

    it('прокрутка страницы по-прежнему закрывает поповер', async () => {
        const user = userEvent.setup();
        render(
            <Select
                value={1}
                options={[
                    { value: 0, label: 'Первый' },
                    { value: 1, label: 'Второй' },
                ]}
                onChange={() => undefined}
                ariaLabel="Очистка буфера"
            />,
        );

        const trigger = screen.getByRole('combobox', { name: 'Очистка буфера' });
        trigger.focus();
        await user.keyboard('{ArrowDown}');
        expect(screen.getByRole('listbox')).toBeTruthy();

        fireEvent.scroll(document);
        expect(screen.queryByRole('listbox')).toBeNull();
    });
});
