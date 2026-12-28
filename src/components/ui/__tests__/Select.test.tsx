import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { Select } from '../Select';

afterEach(cleanup);

function stubScrollIntoView() {
    const spy = vi.fn();
    Element.prototype.scrollIntoView = spy;
    return spy;
}

const languages = Array.from({ length: 35 }, (_, index) => ({
    value: index,
    label: `Язык ${index}`,
}));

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

describe('Select: прокрутка активна только при клавиатурном перемещении', () => {
    afterEach(() => {
        Reflect.deleteProperty(Element.prototype, 'scrollIntoView');
    });

    it('наведение мыши меняет активный пункт, но не прокручивает список', async () => {
        const user = userEvent.setup();
        const scrollSpy = stubScrollIntoView();
        render(<Select value={0} options={languages} onChange={() => undefined} ariaLabel="Язык интерфейса" />);

        const trigger = screen.getByRole('combobox', { name: 'Язык интерфейса' });
        await user.click(trigger);
        expect(screen.getByRole('listbox')).toBeTruthy();
        scrollSpy.mockClear();

        const hovered = screen.getAllByRole('option')[30];
        await user.hover(hovered);

        expect(trigger.getAttribute('aria-activedescendant')).toBe(hovered.id);
        expect(scrollSpy).not.toHaveBeenCalled();
    });

    it('клавиатура прокручивает активный пункт в видимость', async () => {
        const user = userEvent.setup();
        const scrollSpy = stubScrollIntoView();
        render(<Select value={0} options={languages} onChange={() => undefined} ariaLabel="Язык интерфейса" />);

        const trigger = screen.getByRole('combobox', { name: 'Язык интерфейса' });
        trigger.focus();
        await user.keyboard('{ArrowDown}');
        expect(screen.getByRole('listbox')).toBeTruthy();
        expect(scrollSpy).toHaveBeenCalledTimes(1);

        await user.keyboard('{ArrowDown}');
        expect(scrollSpy).toHaveBeenCalledTimes(2);

        await user.keyboard('{End}');
        expect(scrollSpy).toHaveBeenCalledTimes(3);
    });
});
