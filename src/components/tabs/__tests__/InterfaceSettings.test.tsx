import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { LANGUAGES } from '../../../i18n/languages';
import { InterfaceSettings } from '../InterfaceSettings';

afterEach(cleanup);

describe('InterfaceSettings', () => {
    it('shows the theme radio group with the current theme checked', () => {
        render(<InterfaceSettings theme="dark" language="ru" onTheme={vi.fn()} onLanguage={vi.fn()} />);

        expect(screen.getAllByRole('radio')).toHaveLength(3);
        expect(screen.getByRole('radio', { name: 'Тёмная' }).getAttribute('aria-checked')).toBe('true');
        expect(screen.getByRole('radio', { name: 'Светлая' }).getAttribute('aria-checked')).toBe('false');
    });

    it('calls onTheme when a theme radio is clicked', async () => {
        const user = userEvent.setup();
        const onTheme = vi.fn();
        render(<InterfaceSettings theme="dark" language="ru" onTheme={onTheme} onLanguage={vi.fn()} />);

        await user.click(screen.getByRole('radio', { name: 'Системная' }));

        expect(onTheme).toHaveBeenCalledWith('system');
    });

    it('opens the language listbox with all 35 native names', async () => {
        const user = userEvent.setup();
        render(<InterfaceSettings theme="dark" language="ru" onTheme={vi.fn()} onLanguage={vi.fn()} />);

        const trigger = screen.getByRole('combobox', { name: 'Язык интерфейса' });
        expect(trigger.textContent).toContain('Русский');

        trigger.focus();
        await user.keyboard('{ArrowDown}');

        expect(screen.getByRole('listbox')).toBeTruthy();
        const labels = screen.getAllByRole('option').map((option) => option.textContent);
        expect(labels).toHaveLength(LANGUAGES.length);
        expect(labels).toContain('English');
        expect(labels).toContain('Azərbaycanca');
    });

    it('calls onLanguage when an option is chosen', async () => {
        const user = userEvent.setup();
        const onLanguage = vi.fn();
        render(<InterfaceSettings theme="dark" language="ru" onTheme={vi.fn()} onLanguage={onLanguage} />);

        await user.click(screen.getByRole('combobox', { name: 'Язык интерфейса' }));
        await user.click(screen.getByRole('option', { name: 'English' }));

        expect(onLanguage).toHaveBeenCalledWith('en');
    });
});
