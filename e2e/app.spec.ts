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
