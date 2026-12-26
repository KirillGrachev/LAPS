import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';

import { DateTimePicker } from '../DateTimePicker';

const DAY_TEXT_RE = /^\d+$/;

function popover(): HTMLElement {
    const el = document.querySelector('.audit-scroll');
    if (!el) throw new Error('popover is not open');
    return el as HTMLElement;
}

function dayButtons(): HTMLElement[] {
    return Array.from(popover().querySelectorAll('button')).filter((button) =>
        DAY_TEXT_RE.test(button.textContent ?? ''),
    );
}

afterEach(cleanup);

describe('DateTimePicker: сетка календаря', () => {
    it('month with five week rows renders a fixed six-week grid', () => {
        render(<DateTimePicker value="2026-02-10T12:00" onChange={vi.fn()} ariaLabel="expiration" />);

        fireEvent.click(screen.getByRole('button', { name: 'expiration' }));

        expect(dayButtons()).toHaveLength(42);
    });

    it('navigation to a six-week month keeps the grid and the popover position stable', () => {
        render(<DateTimePicker value="2026-02-10T12:00" onChange={vi.fn()} ariaLabel="expiration" />);
        fireEvent.click(screen.getByRole('button', { name: 'expiration' }));

        const styleBefore = popover().getAttribute('style');
        expect(dayButtons()).toHaveLength(42);

        fireEvent.click(screen.getByLabelText('next'));

        expect(dayButtons()).toHaveLength(42);
        expect(popover().getAttribute('style')).toBe(styleBefore);
    });

    it('selecting a day keeps the current time', () => {
        const onChange = vi.fn();
        render(<DateTimePicker value="2026-02-10T12:00" onChange={onChange} ariaLabel="expiration" />);
        fireEvent.click(screen.getByRole('button', { name: 'expiration' }));

        const day15 = dayButtons().find((button) => button.textContent === '15');
        expect(day15).toBeDefined();
        fireEvent.click(day15 as HTMLElement);

        expect(onChange).toHaveBeenCalledWith('2026-02-15T12:00');
    });

    it('closes on Escape', () => {
        render(<DateTimePicker value="2026-02-10T12:00" onChange={vi.fn()} ariaLabel="expiration" />);
        fireEvent.click(screen.getByRole('button', { name: 'expiration' }));
        expect(popover()).toBeTruthy();

        fireEvent.keyDown(document, { key: 'Escape' });

        expect(document.querySelector('.audit-scroll')).toBeNull();
    });
});
