import { test, expect } from './fixture';

test('unsupported links never spend a retrieval', async ({ page }) => {
	const reads: string[] = [];
	page.on('request', (request) => {
		if (new URL(request.url()).pathname.startsWith('/api/')) reads.push(request.method());
	});
	await page.goto('/s/v9_' + 'c'.repeat(32) + '#v3.text.' + 'A'.repeat(43));
	await page.getByRole('button', { name: 'Reveal Secret' }).click();
	await expect(page.getByRole('alert')).toContainText('Unsupported link');
	expect(reads).toEqual([]);
});

test('file size preflight, local download retry and clear', async ({ page }) => {
	const requests: string[] = [];
	page.on('request', (request) => {
		const path = new URL(request.url()).pathname;
		if (path.startsWith('/api/') && path !== '/api/capabilities') requests.push(request.method());
	});
	await page.goto('/share');
	await page.getByRole('tab', { name: 'File' }).click();
	const picker = page.locator('input[type=file]');
	const sample = { name: 'sample.bin', mimeType: 'application/octet-stream' };
	await picker.setInputFiles({ ...sample, buffer: Buffer.alloc(1_048_577) });
	await expect(page.getByRole('alert')).toContainText('File too large');
	await expect(page.getByRole('button', { name: 'Create Secret Link' })).toBeDisabled();
	expect(requests).toEqual([]);
	await picker.setInputFiles({ ...sample, buffer: Buffer.from([0, 128, 255]) });
	await page.getByRole('button', { name: 'Create Secret Link' }).click();
	const link = await page.locator('#result-url').inputValue();
	await page.goto(link);
	await page.getByRole('button', { name: 'Reveal Secret' }).click();
	const save = page.getByRole('button', { name: 'Download sample.bin' });
	await expect(save).toBeVisible();
	await page.evaluate(() => {
		const original = URL.createObjectURL;
		URL.createObjectURL = () => {
			URL.createObjectURL = original;
			throw new Error('Simulated local download failure');
		};
	});
	await save.click();
	await expect(page.getByRole('alert')).toContainText('Download failed');
	const [download] = await Promise.all([page.waitForEvent('download'), save.click()]);
	expect(download.suggestedFilename()).toBe(sample.name);
	await page.getByRole('button', { name: 'Clear from this tab' }).click();
	await expect(page.getByRole('status')).toContainText('Cleared from this tab');
	await expect(save).toHaveCount(0);
	expect(requests).toEqual(['POST', 'POST']);
});
