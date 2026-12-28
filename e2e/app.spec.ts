import { expect, test } from '@playwright/test';

test('тестовый режим: вход, поиск пароля и журнал', async ({ page }) => {
    await page.addInitScript(() => {
        localStorage.setItem(
            'kmaruda-laps-mock-config',
            JSON.stringify({
                schemaVersion: 1,
                theme: 'system',
                language: 'ru',
                ldapUrl: '',
                baseDn: '',
                useStartTls: false,
                allowInvalidTls: false,
                auditEnabled: true,
                clipboardClearSeconds: 30,
                testMode: true,
            }),
        );
    });

    await page.goto('/');
    await page.getByRole('button', { name: 'Войти' }).click();

    await expect(page.getByPlaceholder(/ИМЯ, FQDN ИЛИ IP/)).toBeVisible({ timeout: 15_000 });
    await page.getByPlaceholder(/ИМЯ, FQDN ИЛИ IP/).fill('WS01');
    await page.getByRole('button', { name: 'Найти' }).click();

    await expect(page.getByText('WS01', { exact: true }).first()).toBeVisible();
    await page.getByTitle('Показать').click();
    await expect(page.locator('#currentPassword')).toHaveValue('A6a3#7%eb!57be4a4B');

    await page.getByRole('button', { name: 'Журнал' }).click();
    await expect(page.getByText('Журнал аудита')).toBeVisible();
});

test('тестовый режим: копирование пароля не создаёт иконку закрытия тоста', async ({ page }) => {
    await page.addInitScript(() => {
        localStorage.setItem(
            'kmaruda-laps-mock-config',
            JSON.stringify({
                schemaVersion: 1,
                theme: 'system',
                language: 'ru',
                ldapUrl: '',
                baseDn: '',
                useStartTls: false,
                allowInvalidTls: false,
                auditEnabled: true,
                clipboardClearSeconds: 30,
                testMode: true,
            }),
        );
    });

    await page.goto('/');
    await page.getByRole('button', { name: 'Войти' }).click();

    await expect(page.getByPlaceholder(/ИМЯ, FQDN ИЛИ IP/)).toBeVisible({ timeout: 15_000 });
    await page.getByPlaceholder(/ИМЯ, FQDN ИЛИ IP/).fill('WS01');
    await page.getByRole('button', { name: 'Найти' }).click();

    await expect(page.getByText('WS01', { exact: true }).first()).toBeVisible();
    await page.getByTitle('Показать').click();
    await expect(page.locator('#currentPassword')).toHaveValue('A6a3#7%eb!57be4a4B');

    await page.getByRole('button', { name: 'Копировать' }).click();
    await expect(page.getByRole('button', { name: 'Готово' })).toBeVisible({ timeout: 5_000 });
    await expect(page.getByText('Пароль скопирован в буфер обмена')).toBeVisible();
    await expect(page.locator('[data-close-button]')).toHaveCount(0);
});

test('тестовый режим: переключатель видимости пароля не двигает иконку', async ({ page }) => {
    await page.addInitScript(() => {
        localStorage.setItem(
            'kmaruda-laps-mock-config',
            JSON.stringify({
                schemaVersion: 1,
                theme: 'system',
                language: 'ru',
                ldapUrl: '',
                baseDn: '',
                useStartTls: false,
                allowInvalidTls: false,
                auditEnabled: true,
                clipboardClearSeconds: 30,
                testMode: true,
            }),
        );
    });

    await page.goto('/');
    // The login screen renders after the session check resolves; assert on it
    // before any login so the password field and eye toggle are still mounted.
    const passwordInput = page.locator('#login-password');
    await expect(passwordInput).toBeVisible({ timeout: 15_000 });
    await expect(passwordInput).toHaveAttribute('type', 'password');

    const showButton = page.getByRole('button', { name: 'Показать' });
    await expect(showButton).toBeVisible();
    const buttonBefore = await showButton.boundingBox();
    const iconBefore = await showButton.locator('svg').boundingBox();

    await showButton.click();
    await expect(passwordInput).toHaveAttribute('type', 'text');

    const hideButton = page.getByRole('button', { name: 'Скрыть' });
    await expect(hideButton).toBeVisible();
    const buttonAfter = await hideButton.boundingBox();
    const iconAfter = await hideButton.locator('svg').boundingBox();

    expect(iconBefore?.width).toBe(16);
    expect(iconBefore?.height).toBe(16);
    expect(iconAfter?.width).toBe(16);
    expect(iconAfter?.height).toBe(16);

    // Tailwind h-7/w-7 = 1.75rem; the app sets the root font-size, so derive the
    // expected box from it rather than hardcoding pixels.
    const rootFontSize = await page.evaluate(() => parseFloat(getComputedStyle(document.documentElement).fontSize));
    const expectedButton = 1.75 * rootFontSize;
    expect(buttonBefore?.width).toBeCloseTo(expectedButton, 0);
    expect(buttonBefore?.height).toBeCloseTo(expectedButton, 0);
    expect(Math.abs((buttonAfter?.width ?? 0) - (buttonBefore?.width ?? 0))).toBeLessThanOrEqual(1);
    expect(Math.abs((buttonAfter?.height ?? 0) - (buttonBefore?.height ?? 0))).toBeLessThanOrEqual(1);

    await hideButton.click();
    await expect(passwordInput).toHaveAttribute('type', 'password');
    await expect(showButton).toBeVisible();
});

test('тестовый режим: на экране входа нет индикатора Caps Lock', async ({ page }) => {
    await page.addInitScript(() => {
        localStorage.setItem(
            'kmaruda-laps-mock-config',
            JSON.stringify({
                schemaVersion: 1,
                theme: 'system',
                language: 'ru',
                ldapUrl: '',
                baseDn: '',
                useStartTls: false,
                allowInvalidTls: false,
                auditEnabled: true,
                clipboardClearSeconds: 30,
                testMode: true,
            }),
        );
    });

    await page.goto('/');
    // The Caps Lock indicator must not appear on the login screen even while
    // typing in the password field; assert before any login.
    const passwordInput = page.locator('#login-password');
    await expect(passwordInput).toBeVisible({ timeout: 15_000 });
    await passwordInput.click();
    await page.keyboard.type('demo');

    await expect(page.getByText(/Caps Lock/i)).toHaveCount(0);
});

test('тестовый режим: встроенный управляемый профиль скрывает AD и Безопасность в настройках', async ({ page }) => {
    await page.addInitScript(() => {
        localStorage.setItem(
            'kmaruda-laps-mock-config',
            JSON.stringify({
                schemaVersion: 1,
                theme: 'system',
                language: 'ru',
                ldapUrl: '',
                baseDn: '',
                useStartTls: false,
                allowInvalidTls: false,
                auditEnabled: true,
                clipboardClearSeconds: 30,
                testMode: true,
            }),
        );
        localStorage.setItem('kmaruda-laps-mock-embedded-profile', JSON.stringify({ profile: 'HQ', revision: 1 }));
    });

    await page.goto('/');
    await page.getByRole('button', { name: 'Войти' }).click();

    await expect(page.getByPlaceholder(/ИМЯ, FQDN ИЛИ IP/)).toBeVisible({ timeout: 15_000 });
    await page.getByPlaceholder(/ИМЯ, FQDN ИЛИ IP/).fill('WS01');
    await page.getByRole('button', { name: 'Найти' }).click();

    await expect(page.getByText('WS01', { exact: true }).first()).toBeVisible();

    await page.getByRole('button', { name: 'Настройки' }).click();

    await expect(page.getByText('Интерфейс')).toBeVisible();
    await expect(page.getByText('Active Directory')).not.toBeVisible();
    await expect(page.getByText('Безопасность')).not.toBeVisible();

    await page.getByText('Интерфейс').click();
    await expect(page.getByRole('radiogroup', { name: 'Цветовая тема' })).toBeVisible();
    await expect(page.locator('#interfaceLanguage')).toBeVisible();
});
