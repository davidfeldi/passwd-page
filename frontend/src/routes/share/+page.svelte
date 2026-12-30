<script lang="ts">
	import { onMount } from 'svelte';
	import PassphraseField from '$lib/sharing/PassphraseField.svelte';
	import { validPassphrase } from '$lib/sharing/protected';
	import ReceiptControls from '$lib/sharing/ReceiptControls.svelte';
	import { canCreateProtected, EXPIRIES, TYPES, type Receipt, type SecretType } from '$lib/api';
	import { createShare, createErrorMessage } from '$lib/sharing';
	import { formatBytes, MAX_FILE_BYTES } from '$lib/sharing/files';
	import QRCode from 'qrcode';

	type Mode = 'text' | 'file';

	// Types the user can pick when sending text. The `file` value is
	// auto-applied whenever the File tab is active, so it's excluded here.
	const TEXT_TYPES: SecretType[] = Object.keys(TYPES).filter((t) => t !== 'file') as SecretType[];

	let mode: Mode = $state('text');
	let secret = $state('');
	let selectedFile: File | null = $state(null);
	let dragActive = $state(false);
	let expiresIn = $state<keyof typeof EXPIRIES>('24h');
	let legacy = $state(false);
	let protectionAvailable = $state(false);
	let protectedLink = $state(false);
	let passphrase = $state('');
	let confirmation = $state('');

	let upload: AbortController | undefined;
	let fileInput: HTMLInputElement | undefined = $state();
	onMount(() => {
		canCreateProtected().then(enabled => protectionAvailable = enabled);
		return clearSender;
	});

	function clearPassphrase() {
		passphrase = '';
		confirmation = '';
	}
	let burnAfterRead = $state(true);
	let secretType: SecretType = $state('text');
	let loading = $state(false);
	let errorMsg = $state('');
	let resultUrl = $state('');
	let resultExpiresAt = $state('');
	let copied = $state(false);
	let qrSvg = $state('');
	let receipt = $state<Receipt>();
	let revoked = $state(false);
	let unconfirmed = $state(false);

	const heading = $derived.by(() => {
		if (revoked) return 'Link revoked';
		if (unconfirmed) return 'Revocation unconfirmed';
		return resultUrl ? 'Link ready' : 'Share a secret';
	});
	const burnLabel = $derived(burnAfterRead ? 'once' : 'until expiry');

	const canSubmit = $derived(
		!loading && (mode === 'text' ? secret.trim().length > 0 : selectedFile !== null) &&
		(!protectedLink || (protectionAvailable && !legacy && validPassphrase(passphrase) && passphrase === confirmation))
	);

	function pickFile(files: FileList | null | undefined) {
		errorMsg = '';
		if (loading || !files || files.length === 0) return;
		const f = files[0];
		if (f.size > MAX_FILE_BYTES) {
			selectedFile = null;
			errorMsg = 'File too large (max 1 MiB)';
			return;
		}
		selectedFile = f;
	}

	function onFileInput(e: Event) {
		const input = e.currentTarget as HTMLInputElement;
		pickFile(input.files);
	}

	function onDrop(e: DragEvent) {
		e.preventDefault();
		dragActive = false;
		pickFile(e.dataTransfer?.files ?? null);
	}

	function onDragOver(e: DragEvent) {
		e.preventDefault();
		dragActive = true;
	}

	function onDragLeave(e: DragEvent) {
		e.preventDefault();
		dragActive = false;
	}

	function setMode(m: Mode) {
		mode = m;
		errorMsg = '';
	}

	async function handleCreate() {
		if (!canSubmit) return;
		const controller = new AbortController();
		upload = controller;
		loading = true;
		errorMsg = '';
		try {
			const result = await createShare(
				mode === 'file' && selectedFile
					? { kind: 'file', file: selectedFile }
					: { kind: 'text', text: secret, type: secretType },
				{ version: protectedLink ? 'v3p' : legacy ? 'legacy' : 'v3', expiresIn, burnAfterRead },
				protectedLink ? passphrase : undefined, controller.signal
			);
			if (controller.signal.aborted) return;
			resultUrl = window.location.origin + result.path;
			resultExpiresAt = result.expiresAt;
			receipt = result.receipt;
			clearPassphrase();
			secret = '';
			selectedFile = null;
			try {
				const svg = await QRCode.toString(resultUrl, {
					type: 'svg',
					margin: 1,
					width: 240,
					errorCorrectionLevel: 'M'
				});
				if (!controller.signal.aborted) qrSvg = svg;
			} catch {
				if (!controller.signal.aborted) qrSvg = '';
			}
		} catch (error) {
			if (!controller.signal.aborted) errorMsg = createErrorMessage(error);
		} finally {
			if (upload === controller) {
				upload = undefined;
				loading = false;
			}
		}
	}

	function clearSender() {
		upload?.abort();
		upload = undefined;
		loading = false;
		if (fileInput) fileInput.value = '';
		secret = '';
		selectedFile = null;
		resultUrl = '';
		receipt = undefined;
		revoked = false;
		unconfirmed = false;
		legacy = false;
		protectedLink = false;
		clearPassphrase();
		resultExpiresAt = '';
		errorMsg = '';
		copied = false;
		qrSvg = '';
	}

	function onrevoked() {
		// Importing a receipt should leave an unrelated draft intact.
		if (resultUrl) clearSender();
		revoked = true;
	}

	function resetForm() {
		if (revoked) revoked = false;
		else clearSender();
		requestAnimationFrame(() => {
			if (mode === 'text') document.getElementById('secret-input')?.focus();
		});
	}

	async function copyUrl() {
		try {
			await navigator.clipboard.writeText(resultUrl);
			copied = true;
			setTimeout(() => (copied = false), 2000);
		} catch {
			const el = document.getElementById('result-url') as HTMLInputElement | null;
			el?.select();
		}
	}

</script>

<svelte:window onpagehide={clearSender} />

<svelte:head>
	<title>passwd.page — Share a secret</title>
	<meta name="description" content="Share a password or file. Encrypted client-side, auto-expires, optional burn after reading." />
</svelte:head>

<main>
	<div class="container">
		<header>
			<div class="brand-pill">
				<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#18E299" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
					<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
					<path d="M7 11V7a5 5 0 0 1 10 0v4"/>
				</svg>
				<span class="brand-name">passwd.page</span>
			</div>
			<h1 class="subtitle" aria-live="polite">{heading}</h1>
		</header>

		{#if revoked}
			<div class="result-card" role="status">
				<p class="result-info">Future retrievals have stopped. Copies already saved or in transit may still exist.</p>
				<button type="button" class="btn-reset" onclick={resetForm}>Create another</button>
			</div>
		{:else if !resultUrl}
			<form onsubmit={(e) => { e.preventDefault(); handleCreate(); }}>
				<div class="tabs" role="tablist" aria-label="Secret type">
					<button
						type="button"
						role="tab"
						aria-selected={mode === 'text'}
						class="tab"
						class:active={mode === 'text'}
						onclick={() => setMode('text')}
						disabled={loading}
					>
						Text
					</button>
					<button
						type="button"
						role="tab"
						aria-selected={mode === 'file'}
						class="tab"
						class:active={mode === 'file'}
						onclick={() => setMode('file')}
						disabled={loading}
					>
						File
					</button>
				</div>

				{#if mode === 'text'}
					<div class="field">
						<label for="secret-input" class="sr-only">Your secret</label>
						<textarea
							id="secret-input"
							autocomplete="off"
							bind:value={secret}
							placeholder="Paste your secret here..."
							rows="5"
							disabled={loading}
						></textarea>
					</div>
				{:else}
					<div class="field">
						<label
							class="drop-zone"
							class:dragover={dragActive}
							class:has-file={selectedFile !== null}
							ondragover={onDragOver}
							ondragleave={onDragLeave}
							ondrop={onDrop}
						>
							<input
								type="file"
								class="file-input"
								bind:this={fileInput}
								onchange={onFileInput}
								disabled={loading}
							/>
							{#if selectedFile}
								<div class="drop-label">
									<strong>{selectedFile.name}</strong>
									<span class="drop-sub">{formatBytes(selectedFile.size)} - click or drop to replace</span>
								</div>
							{:else}
								<div class="drop-label">
									<strong>Drop a file here</strong>
									<span class="drop-sub">or click to choose (max 1 MiB)</span>
								</div>
							{/if}
						</label>
					</div>
				{/if}

				<div class="controls">
					<div class="control-group">
						<label for="expiry-select">Expires in</label>
						<select id="expiry-select" bind:value={expiresIn} disabled={loading}>
							{#each Object.entries(EXPIRIES) as [value, label]}
								<option {value}>{label}</option>
							{/each}
						</select>
					</div>

					{#if mode === 'text'}
						<div class="control-group">
							<label for="type-select">Type</label>
							<select id="type-select" bind:value={secretType} disabled={loading}>
								{#each TEXT_TYPES as t}
									<option value={t}>{t}</option>
								{/each}
							</select>
						</div>
					{/if}

					<div class="control-group">
						<label class="toggle-label">
							<input
								type="checkbox"
								bind:checked={burnAfterRead}
								disabled={loading}
								class="toggle-input"
							/>
							<span class="toggle-switch" aria-hidden="true"></span>
							Burn after reading
						</label>
					</div>
				</div>

				{#if protectionAvailable}
					<div class="protection">
						<label class="toggle-label">
							<input type="checkbox" bind:checked={protectedLink} disabled={loading || legacy}
								onchange={() => clearPassphrase()} />
							Require a passphrase
						</label>
						{#if protectedLink}
							<p class="result-info">Use a strong, unique passphrase. Send it separately. The recipient needs a supported browser.</p>
							<PassphraseField id="passphrase-input" bind:value={passphrase} disabled={loading} />
							<PassphraseField id="passphrase-confirm-input" label="Confirm passphrase" bind:value={confirmation} disabled={loading} />
							{#if confirmation && passphrase !== confirmation}
								<p class="error" role="alert">Passphrases do not match.</p>
							{:else if passphrase && !validPassphrase(passphrase)}
								<p class="error" role="alert">Enter a valid Unicode passphrase.</p>
							{/if}
						{/if}
					</div>
				{/if}
				<label class="toggle-label">
					<input type="checkbox" bind:checked={legacy} disabled={loading || protectedLink} />
					Create a legacy link for older clients
				</label>
				{#if legacy}
					<p class="result-info">
						Legacy links send the type hint to the server.
						{#if mode === 'file'}
							<strong class="warning" role="alert">Older clients can lose file data. Use an updated reader.</strong>
						{/if}
					</p>
				{/if}
				<p class="result-info">
					{#if protectedLink}
						The recipient can retrieve the encrypted share {burnLabel}. They need the full link and passphrase to unlock it.
					{:else}
						Anyone with the full link can retrieve this secret {burnLabel}.
					{/if}
				</p>

				{#if errorMsg}
					<div class="error" role="alert">{errorMsg}</div>
				{/if}

				<button type="submit" class="btn-create" disabled={loading || !canSubmit}>
					{#if loading}
						<span class="spinner" aria-hidden="true"></span>
						Encrypting...
					{:else}
						Create Secret Link
					{/if}
				</button>
			</form>
			<ReceiptControls disabled={loading} {onrevoked} />
		{:else}
			<div class="result">
				<div class="result-card">
					<label for="result-url" class="sr-only">Secret link</label>
					<input
						id="result-url"
						type="text"
						value={resultUrl}
						readonly
						class="result-url"
						onclick={(e) => (e.currentTarget as HTMLInputElement).select()}
					/>
					<button type="button" class="btn-copy" class:copied onclick={copyUrl}>
						{#if copied}
							<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>
							Copied!
						{:else}
							Copy
						{/if}
					</button>
				</div>

				{#if qrSvg && !unconfirmed}
					<div class="qr-wrap">
						<div class="qr-frame">
							<div class="qr-svg">{@html qrSvg}</div>
						</div>
						<p class="qr-caption">Scan to open on another device</p>
					</div>
				{/if}

				<p class="result-info">
					{#if unconfirmed}
						<strong class="warning">This link may still work. Keep the receipt to try revoking it again.</strong>
					{:else}
						Copy the entire link, including everything after the <strong>#</strong>.
					{/if}
					Expires <time datetime={resultExpiresAt}>{new Date(resultExpiresAt).toUTCString()}</time>.
					{#if protectedLink && !unconfirmed}
						<strong>Passphrase required.</strong> Send it through a separate channel.
					{:else if !unconfirmed}
						Anyone with the link can retrieve the secret <strong>{burnLabel}</strong>.
					{/if}
				</p>

				{#if receipt}
					<ReceiptControls {receipt} {onrevoked} onunconfirmed={() => unconfirmed = true} />
				{:else}
					<p class="result-info">No cancellation receipt is available for this link.</p>
				{/if}

				<button type="button" class="btn-reset" onclick={resetForm}>
					Create another
				</button>
			</div>
		{/if}
	</div>
</main>

<style>
	.sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip: rect(0, 0, 0, 0);
		white-space: nowrap;
		border: 0;
	}

	main {
		min-height: 100vh;
		display: flex;
		align-items: center;
		justify-content: center;
		padding: 2rem 1.5rem;
		font-family: var(--font-body);
	}

	.container {
		width: 100%;
		max-width: 500px;
		animation: rise 0.6s cubic-bezier(0.2, 0.7, 0.2, 1) both;
	}

	@keyframes rise {
		from { opacity: 0; transform: translateY(16px); filter: blur(3px); }
		to { opacity: 1; transform: translateY(0); filter: blur(0); }
	}

	header {
		text-align: center;
		margin-bottom: 2rem;
	}

	.subtitle {
		margin: 0.85rem 0 0;
		color: var(--ink-dim);
		font-family: var(--font-display);
		font-size: 22px;
		font-weight: 600;
		letter-spacing: -0.01em;
		color: var(--ink);
	}

	/* --- Form: the glass vault panel --- */

	form {
		display: flex;
		flex-direction: column;
		gap: 1.25rem;
		background: var(--glass-bg);
		border: 1px solid var(--line);
		border-radius: var(--r-card);
		box-shadow: var(--glass-shadow);
		backdrop-filter: blur(24px);
		-webkit-backdrop-filter: blur(24px);
		padding: 1.5rem;
	}

	/* --- Tabs --- */

	.tabs {
		display: inline-flex;
		align-self: flex-start;
		gap: 0.25rem;
		padding: 0.25rem;
		background: rgba(0, 0, 0, 0.3);
		border: 1px solid rgba(255, 255, 255, 0.05);
		border-radius: var(--r-pill);
	}

	.tab {
		appearance: none;
		border: none;
		background: transparent;
		color: var(--ink-faint);
		font-family: var(--font-body);
		font-size: 13px;
		font-weight: 500;
		padding: 0.4rem 1.1rem;
		border-radius: var(--r-pill);
		cursor: pointer;
		transition: background 0.15s, color 0.15s;
	}

	.tab:hover:not(:disabled):not(.active) { color: var(--ink); }

	.tab.active {
		background: rgba(60, 242, 176, 0.12);
		color: var(--mint);
		box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08);
	}

	.tab:focus-visible {
		outline: 2px solid var(--mint);
		outline-offset: 2px;
	}

	.tab:disabled { opacity: 0.5; cursor: not-allowed; }

	/* --- Drop zone --- */

	.drop-zone {
		display: flex;
		align-items: center;
		justify-content: center;
		width: 100%;
		min-height: 130px;
		padding: 1.5rem 1rem;
		border: 1.5px dashed rgba(255, 255, 255, 0.16);
		border-radius: var(--r-field);
		background: rgba(0, 0, 0, 0.2);
		cursor: pointer;
		text-align: center;
		transition: border-color 0.15s, background 0.15s, box-shadow 0.15s;
		box-sizing: border-box;
	}

	.drop-zone:hover,
	.drop-zone.dragover {
		border-color: var(--mint);
		background: rgba(60, 242, 176, 0.05);
		box-shadow: 0 0 28px -10px var(--mint-glow);
	}

	.drop-zone.has-file {
		border-style: solid;
		border-color: rgba(60, 242, 176, 0.4);
		background: rgba(60, 242, 176, 0.05);
	}

	.drop-zone:focus-within {
		border-color: var(--mint);
		box-shadow: 0 0 0 3px rgba(60, 242, 176, 0.15);
	}

	.file-input {
		position: absolute;
		width: 1px;
		height: 1px;
		opacity: 0;
		pointer-events: none;
	}

	.drop-label {
		display: flex;
		flex-direction: column;
		gap: 0.25rem;
	}

	.drop-label strong {
		color: var(--ink);
		font-size: 14px;
		font-weight: 600;
		word-break: break-all;
	}

	.drop-sub {
		color: var(--ink-faint);
		font-size: 12px;
	}

	textarea {
		width: 100%;
		background: rgba(0, 0, 0, 0.3);
		border: 1px solid rgba(255, 255, 255, 0.08);
		border-radius: var(--r-field);
		color: var(--ink);
		font-family: var(--font-mono);
		font-size: 14px;
		padding: 0.85rem 1rem;
		resize: vertical;
		min-height: 130px;
		outline: none;
		transition: border-color 0.2s, box-shadow 0.2s;
		box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.03);
	}

	textarea::placeholder { color: var(--ink-faint); }

	textarea:focus {
		border-color: var(--mint);
		box-shadow: 0 0 0 3px rgba(60, 242, 176, 0.12);
	}

	textarea:disabled { opacity: 0.5; }

	/* --- Controls row --- */

	.controls {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 1rem;
		flex-wrap: wrap;
	}

	.control-group {
		display: flex;
		align-items: center;
		gap: 0.5rem;
		font-size: 13px;
		color: var(--ink-dim);
	}

	.control-group label { white-space: nowrap; }

	select {
		background: rgba(0, 0, 0, 0.3);
		border: 1px solid rgba(255, 255, 255, 0.1);
		border-radius: var(--r-pill);
		color: var(--ink);
		font-family: var(--font-body);
		font-size: 13px;
		font-weight: 500;
		padding: 0.35rem 0.75rem;
		outline: none;
		cursor: pointer;
		appearance: auto;
	}

	select:focus {
		border-color: var(--mint);
		box-shadow: 0 0 0 3px rgba(60, 242, 176, 0.12);
	}

	.protection {
		border-block: 1px solid var(--line);
		padding-block: 1rem;
	}

	.toggle-label input { accent-color: var(--mint); }

	/* --- Toggle switch --- */

	.toggle-label {
		display: flex;
		align-items: center;
		gap: 0.5rem;
		cursor: pointer;
		user-select: none;
		font-size: 13px;
		color: var(--ink-dim);
	}

	.toggle-input {
		position: absolute;
		opacity: 0;
		width: 0;
		height: 0;
	}

	.toggle-switch {
		width: 34px;
		height: 18px;
		background: rgba(255, 255, 255, 0.1);
		border-radius: 9px;
		position: relative;
		transition: background 0.2s, box-shadow 0.2s;
		flex-shrink: 0;
	}

	.toggle-switch::after {
		content: '';
		position: absolute;
		top: 2px;
		left: 2px;
		width: 14px;
		height: 14px;
		border-radius: 50%;
		background: var(--ink-faint);
		transition: transform 0.2s, background 0.2s;
	}

	.toggle-input:checked + .toggle-switch {
		background: rgba(60, 242, 176, 0.25);
		box-shadow: 0 0 14px -4px var(--mint-glow);
	}

	.toggle-input:checked + .toggle-switch::after {
		transform: translateX(16px);
		background: var(--mint);
	}

	.toggle-input:focus-visible + .toggle-switch {
		outline: 2px solid var(--mint);
		outline-offset: 2px;
	}

	/* --- Create button --- */

	.btn-create {
		width: 100%;
		padding: 0.9rem 1rem;
		background: linear-gradient(180deg, var(--mint), var(--mint-deep));
		color: #04140d;
		font-family: var(--font-body);
		font-size: 15px;
		font-weight: 600;
		border: none;
		border-radius: var(--r-pill);
		cursor: pointer;
		display: flex;
		align-items: center;
		justify-content: center;
		gap: 0.5rem;
		box-shadow:
			inset 0 1px 0 rgba(255, 255, 255, 0.4),
			0 12px 28px -10px var(--mint-glow);
		transition: filter 0.2s, transform 0.1s, box-shadow 0.2s;
	}

	.btn-create:hover:not(:disabled) {
		filter: brightness(1.06);
		box-shadow:
			inset 0 1px 0 rgba(255, 255, 255, 0.4),
			0 16px 36px -10px var(--mint-glow);
	}

	.btn-create:active:not(:disabled) { transform: scale(0.99); }

	.btn-create:disabled {
		opacity: 0.35;
		cursor: not-allowed;
	}

	.btn-create:focus-visible {
		outline: 2px solid var(--mint);
		outline-offset: 3px;
	}

	/* --- Spinner --- */

	.spinner {
		width: 16px;
		height: 16px;
		border: 2px solid #04140d;
		border-top-color: transparent;
		border-radius: 50%;
		animation: spin 0.6s linear infinite;
	}

	@keyframes spin {
		to { transform: rotate(360deg); }
	}

	/* --- Error --- */

	.error {
		color: var(--danger);
		font-size: 13px;
		padding: 0.5rem 0;
	}

	/* --- Result --- */

	.result {
		animation: rise 0.45s cubic-bezier(0.2, 0.7, 0.2, 1) both;
	}

	.result-card {
		background: var(--glass-bg-strong);
		border: 1px solid rgba(60, 242, 176, 0.2);
		border-radius: var(--r-card);
		padding: 1.25rem;
		box-shadow:
			inset 0 1px 0 rgba(255, 255, 255, 0.08),
			0 24px 48px -24px rgba(0, 0, 0, 0.65),
			0 0 40px -16px var(--mint-glow);
		backdrop-filter: blur(24px);
		-webkit-backdrop-filter: blur(24px);
		display: flex;
		flex-direction: column;
		gap: 0.75rem;
	}

	.result-url {
		width: 100%;
		background: rgba(0, 0, 0, 0.35);
		border: 1px solid rgba(255, 255, 255, 0.1);
		border-radius: 10px;
		color: var(--mint);
		font-family: var(--font-mono);
		font-size: 13px;
		padding: 0.7rem 0.85rem;
		outline: none;
		text-overflow: ellipsis;
		overflow: hidden;
		white-space: nowrap;
	}

	.btn-copy {
		align-self: flex-end;
		display: inline-flex;
		align-items: center;
		gap: 0.35rem;
		background: rgba(255, 255, 255, 0.1);
		border: 1px solid rgba(255, 255, 255, 0.12);
		color: var(--ink);
		font-family: var(--font-body);
		font-size: 13px;
		font-weight: 500;
		padding: 0.5rem 1.25rem;
		border-radius: var(--r-pill);
		cursor: pointer;
		white-space: nowrap;
		transition: background 0.15s, color 0.15s, border-color 0.15s;
	}

	.btn-copy:hover {
		background: rgba(255, 255, 255, 0.16);
	}

	.btn-copy.copied {
		background: rgba(60, 242, 176, 0.15);
		border-color: rgba(60, 242, 176, 0.4);
		color: var(--mint);
	}

	.btn-copy:focus-visible {
		outline: 2px solid var(--mint);
		outline-offset: 2px;
	}

	.result-info {
		color: var(--ink-dim);
		font-size: 13px;
		margin: 1rem 0 0.5rem;
		line-height: 1.7;
	}

	.result-info strong {
		color: var(--ink);
		font-weight: 600;
	}

	.result-info .warning {
		display: block;
		color: var(--warning);
	}

	.btn-reset {
		background: none;
		border: none;
		color: var(--mint);
		font-family: var(--font-body);
		font-size: 13px;
		font-weight: 500;
		cursor: pointer;
		padding: 0.4rem 0;
		min-height: 44px;
	}

	.btn-reset:hover { color: var(--mint-deep); }

	.btn-reset:focus-visible {
		outline: 2px solid var(--mint);
		outline-offset: 2px;
	}

	/* --- QR code --- */

	.qr-wrap {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 0.5rem;
		margin-top: 1.25rem;
	}

	.qr-frame {
		background: #ffffff;
		border: 1px solid rgba(255, 255, 255, 0.2);
		border-radius: 14px;
		padding: 12px;
		box-shadow: 0 20px 44px -18px rgba(0, 0, 0, 0.7);
		width: 100%;
		max-width: 240px;
		box-sizing: content-box;
	}

	.qr-svg {
		width: 100%;
		line-height: 0;
	}

	.qr-svg :global(svg) {
		display: block;
		width: 100%;
		height: auto;
		max-width: 100%;
	}

	.qr-caption {
		margin: 0;
		font-size: 12px;
		color: var(--ink-faint);
		text-align: center;
	}

	/* --- Responsive --- */

	@media (max-width: 480px) {
		.controls {
			flex-direction: column;
			align-items: flex-start;
		}

		.qr-frame { max-width: 200px; }
	}
</style>
