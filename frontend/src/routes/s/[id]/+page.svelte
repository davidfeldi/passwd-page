<script lang="ts">
	import { page } from '$app/stores';
	import { onDestroy } from 'svelte';
	import PassphraseField from '$lib/sharing/PassphraseField.svelte';
	import { validPassphrase } from '$lib/sharing/protected';
	import { IDs, TYPES } from '$lib/api';
	import { consume, inspectURL, RevealError, unlock, type PendingShare, type Payload } from '$lib/sharing';
	import { downloadFile, formatBytes, rawFile, type SharedFile } from '$lib/sharing/files';

	type ViewState =
		| { kind: 'ready' }
		| { kind: 'loading' }
		| { kind: 'cleared' }
		| { kind: 'revealed'; payload: Payload; burnAfterRead: boolean }
		| { kind: 'error'; code: keyof typeof errorMessages };

	let state: ViewState = $state({ kind: 'ready' });
	let copied = $state(false);
	let downloadFailed = $state(false);
	let passphrase = $state('');
	let pending = $state<PendingShare>();
	const legacyLink = $derived(IDs.legacy.test($page.params.id ?? ''));
	const protectedLink = $derived(IDs.v3p.test($page.params.id ?? ''));
	let generation = 0;
	onDestroy(clear);

	function save(file: SharedFile) {
		downloadFailed = false;
		try {
			downloadFile(file);
		} catch {
			downloadFailed = true;
		}
	}

	function clear() {
		generation++;
		passphrase = '';
		pending = undefined;
		state = { kind: 'cleared' };
		copied = false;
		downloadFailed = false;
	}

	async function handleReveal() {
		if (state.kind !== 'ready' || (protectedLink && !validPassphrase(passphrase))) return;
		const attempt = ++generation;
		const entered = passphrase;
		passphrase = '';
		state = { kind: 'loading' };
		try {
			const link = await inspectURL(new URL(window.location.href));
			if (attempt !== generation) return;
			const result = link.version === 'v3p'
				? await unlock(link, entered, pending)
				: await consume(link);
			if (attempt !== generation) return;
			if ('retry' in result && result.retry) {
				pending = result.retry;
				state = { kind: 'ready' };
				return;
			}
			pending = undefined;
			state = { kind: 'revealed', payload: result.payload, burnAfterRead: result.burnAfterRead };
		} catch (error) {
			if (attempt !== generation) return;
			pending = undefined;
			state = { kind: 'error', code: error instanceof RevealError ? error.code : 'server-error' };
		}
	}

	async function copySecret() {
		if (state.kind !== 'revealed' || state.payload.kind !== 'text') return;
		try {
			await navigator.clipboard.writeText(state.payload.text);
			copied = true;
			setTimeout(() => (copied = false), 2000);
		} catch {
			// fallback: do nothing
		}
	}

	const errorMessages = $derived({
		unsupported: {
			title: 'Unsupported link',
			detail: 'This client cannot read this link. Nothing was retrieved.'
		},
		'rate-limit': {
			title: 'Too many requests',
			detail: 'Wait a minute, then reopen the link.'
		},
		'not-found': {
			title: 'Secret not found',
			detail: legacyLink
				? 'This secret may have been viewed already or expired.'
				: 'This secret may have been viewed already, expired or revoked.'
		},
		'invalid-link': {
			title: 'Invalid link',
			detail: 'Check that the entire link is present, including the key after #.'
		},
		'decrypt-failed': {
			title: 'Decryption failed',
			detail: 'Could not decrypt this secret. The link may be corrupted.'
		},
		'server-error': {
			title: 'Transfer interrupted',
			detail: 'The server may have removed its copy. For a one-time link, ask the sender for a new one.'
		}
	});
</script>

<svelte:window onpagehide={clear} />

<svelte:head>
	<title>passwd.page — View secret</title>
	<meta name="description" content="View a shared secret securely." />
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
		</header>

		{#if state.kind === 'ready'}
			<form class="ready" onsubmit={(e) => { e.preventDefault(); handleReveal(); }}>
				{#if pending}
					<p class="ready-msg" role="alert">That passphrase didn’t unlock the share.</p>
					<p class="note">The encrypted data is in this tab. Retry here without retrieving it again. Reloading may lose your only copy.</p>
				{:else}
					<p class="ready-msg">Someone shared a secret with you.</p>
					<p class="note">For a one-time link, retrieval removes the server copy. Keep this tab open until you’ve saved the secret.</p>
				{/if}
				{#if protectedLink}
					<PassphraseField id="unlock-input" bind:value={passphrase} />
				{/if}
				<button type="submit" class="btn-reveal" class:protectedLink disabled={protectedLink && !validPassphrase(passphrase)}>
					{pending ? 'Unlock on this device' : 'Reveal Secret'}
				</button>
				{#if pending}
					<button type="button" class="link-home" onclick={clear}>Clear from this tab</button>
				{/if}
			</form>

		{:else if state.kind === 'loading'}
			<div class="loading-state">
				<span class="spinner" aria-hidden="true"></span>
				<p>Decrypting...</p>
			</div>

		{:else if state.kind === 'cleared'}
			<div class="ready" role="status">
				<p class="ready-msg">Cleared from this tab</p>
				<p class="note">Your clipboard, downloads and browser history may still contain copies.</p>
				<a href="/share" class="link-home">Share a secret</a>
			</div>

		{:else if state.kind === 'revealed'}
			{@const payload = state.payload}
			<div class="revealed" role="status">
				<div class="type-label" aria-label="Secret type">
					<span class="type-dot" aria-hidden="true"></span>
					<span>{TYPES[payload.type]}</span>
				</div>
				{#if payload.kind === 'file'}
					{@const file = payload.file}
					<div class="secret-card file-card">
						<div class="file-info">
							<p class="file-line">
								<strong>File:</strong> {file.name}
								<span class="file-meta">({file.mime}, {formatBytes(file.bytes.byteLength)})</span>
							</p>
						</div>
						<button type="button" class="btn-download" onclick={() => save(file)}>
							Download {file.name}
						</button>
					</div>
				{:else}
					<div class="secret-card">
						<pre class="secret-text">{payload.text}</pre>
						<button type="button" class="btn-copy" class:copied onclick={copySecret}>
							{#if copied}
								<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>
								Copied!
							{:else}
								Copy
							{/if}
						</button>
					</div>
				{/if}
				{#if payload.original}
					{@const original = rawFile(payload.original)}
					<button class="link-home secondary" onclick={() => save(original)}>Save original bytes</button>
				{/if}
				{#if downloadFailed}
					<p class="note" role="alert">Download failed. Try saving again before leaving this tab.</p>
				{/if}
				<div class="warning-box" class:burn={state.burnAfterRead}>
					{#if state.burnAfterRead}
						<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="flex-shrink:0"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
						<p>The server removed its copy. Save what you need before closing this tab.</p>
					{:else}
						<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="flex-shrink:0"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
						<p>{legacyLink ? 'This link can be used again until it expires.' : 'This link can be used again until it expires or is revoked.'}</p>
					{/if}
				</div>
				<button type="button" class="link-home secondary" onclick={clear}>Clear from this tab</button>
				<a href="/share" class="link-home">Share a secret</a>
			</div>

		{:else if state.kind === 'error'}
			<div class="error-card" role="alert">
				<div class="error-icon-wrap">
					<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#d45656" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
						<circle cx="12" cy="12" r="10"/>
						<line x1="15" y1="9" x2="9" y2="15"/>
						<line x1="9" y1="9" x2="15" y2="15"/>
					</svg>
				</div>
				<h2 class="error-title">{errorMessages[state.code].title}</h2>
				<p class="error-detail">{errorMessages[state.code].detail}</p>
				<a href="/share" class="link-home">Share a secret</a>
			</div>
		{/if}
	</div>
</main>

<style>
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

	header {
		text-align: center;
		margin-bottom: 2.5rem;
	}

	/* --- State: Ready (the sealed chamber) --- */

	.ready {
		text-align: center;
		background: var(--glass-bg);
		border: 1px solid var(--line);
		border-radius: var(--r-card);
		box-shadow: var(--glass-shadow);
		backdrop-filter: blur(24px);
		-webkit-backdrop-filter: blur(24px);
		padding: 2.5rem 2rem;
		animation: rise 0.45s cubic-bezier(0.2, 0.7, 0.2, 1) both;
	}

	.ready-msg {
		color: var(--ink);
		font-family: var(--font-display);
		font-size: 19px;
		font-weight: 600;
		letter-spacing: -0.01em;
		margin: 0 0 1.75rem;
		line-height: 1.4;
	}

	.btn-reveal {
		width: 100%;
		padding: 0.95rem 1rem;
		background: linear-gradient(180deg, var(--mint), var(--mint-deep));
		color: #04140d;
		font-family: var(--font-body);
		font-size: 15px;
		font-weight: 600;
		border: none;
		border-radius: var(--r-pill);
		cursor: pointer;
		box-shadow:
			inset 0 1px 0 rgba(255, 255, 255, 0.4),
			0 12px 28px -10px var(--mint-glow);
		transition: filter 0.2s, transform 0.1s, box-shadow 0.2s;
	}

	.btn-reveal:disabled {
		opacity: 0.55;
		cursor: not-allowed;
	}

	.btn-reveal.protectedLink { margin-top: 1.25rem; }

	.btn-reveal:hover:not(:disabled) {
		filter: brightness(1.06);
		box-shadow:
			inset 0 1px 0 rgba(255, 255, 255, 0.4),
			0 16px 36px -10px var(--mint-glow);
	}

	.btn-reveal:active { transform: scale(0.99); }

	.btn-reveal:focus-visible {
		outline: 2px solid var(--mint);
		outline-offset: 3px;
	}

	/* --- State: Loading --- */

	.loading-state {
		text-align: center;
		animation: rise 0.35s ease both;
	}

	.loading-state p {
		color: var(--ink-dim);
		font-size: 14px;
		margin: 0.75rem 0 0;
	}

	.spinner {
		display: inline-block;
		width: 24px;
		height: 24px;
		border: 2px solid var(--mint);
		border-top-color: transparent;
		border-radius: 50%;
		animation: spin 0.6s linear infinite;
	}

	@keyframes spin {
		to { transform: rotate(360deg); }
	}

	@keyframes rise {
		from { opacity: 0; transform: translateY(14px); filter: blur(3px); }
		to { opacity: 1; transform: translateY(0); filter: blur(0); }
	}

	.note {
		color: var(--ink-dim);
		font-size: 14px;
		margin-bottom: 1.25rem;
	}

	.secondary {
		border: 0;
		background: transparent;
		margin-right: 1rem;
		cursor: pointer;
	}

	/* --- State: Revealed --- */

	.revealed {
		animation: rise 0.45s cubic-bezier(0.2, 0.7, 0.2, 1) both;
	}

	.type-label {
		display: inline-flex;
		align-items: center;
		gap: 0.4rem;
		margin: 0 0 0.6rem;
		padding: 0.3rem 0.7rem;
		border: 1px solid rgba(60, 242, 176, 0.22);
		border-radius: var(--r-pill);
		background: rgba(60, 242, 176, 0.07);
		color: var(--ink-dim);
		font-family: var(--font-mono);
		font-size: 11px;
		font-weight: 500;
		letter-spacing: 0.04em;
	}

	.type-dot {
		width: 6px;
		height: 6px;
		border-radius: 50%;
		background: var(--mint);
		box-shadow: 0 0 8px var(--mint-glow);
		display: inline-block;
	}

	.secret-card {
		background: var(--glass-bg-strong);
		border: 1px solid rgba(60, 242, 176, 0.2);
		border-radius: var(--r-card);
		position: relative;
		overflow: hidden;
		box-shadow:
			inset 0 1px 0 rgba(255, 255, 255, 0.08),
			0 24px 48px -24px rgba(0, 0, 0, 0.65),
			0 0 40px -16px var(--mint-glow);
		backdrop-filter: blur(24px);
		-webkit-backdrop-filter: blur(24px);
	}

	.secret-text {
		margin: 0;
		padding: 1.25rem;
		padding-right: 5rem;
		color: var(--ink);
		font-family: var(--font-mono);
		font-size: 14px;
		white-space: pre-wrap;
		word-break: break-all;
		line-height: 1.6;
		max-height: 300px;
		overflow-y: auto;
		animation: decrypt 0.8s cubic-bezier(0.2, 0.7, 0.2, 1) both;
	}

	@keyframes decrypt {
		from { opacity: 0; filter: blur(8px); letter-spacing: 0.08em; }
		to { opacity: 1; filter: blur(0); letter-spacing: 0; }
	}

	.btn-copy {
		position: absolute;
		top: 0.75rem;
		right: 0.75rem;
		display: inline-flex;
		align-items: center;
		gap: 0.3rem;
		background: rgba(255, 255, 255, 0.1);
		border: 1px solid rgba(255, 255, 255, 0.12);
		color: var(--ink);
		font-family: var(--font-body);
		font-size: 12px;
		font-weight: 500;
		padding: 0.35rem 0.85rem;
		border-radius: var(--r-pill);
		cursor: pointer;
		white-space: nowrap;
		backdrop-filter: blur(8px);
		-webkit-backdrop-filter: blur(8px);
		transition: background 0.15s, color 0.15s, border-color 0.15s;
	}

	.btn-copy:hover { background: rgba(255, 255, 255, 0.16); }

	.btn-copy.copied {
		background: rgba(60, 242, 176, 0.15);
		border-color: rgba(60, 242, 176, 0.4);
		color: var(--mint);
	}

	.btn-copy:focus-visible {
		outline: 2px solid var(--mint);
		outline-offset: 2px;
	}

	.file-card {
		padding: 1.25rem;
		display: flex;
		flex-direction: column;
		gap: 1rem;
	}

	.file-info { font-family: var(--font-body); }

	.file-line {
		margin: 0;
		color: var(--ink);
		font-size: 14px;
		line-height: 1.5;
		word-break: break-all;
	}

	.file-line strong { font-weight: 600; }

	.file-meta {
		color: var(--ink-faint);
		font-size: 12px;
		margin-left: 0.25rem;
	}

	.btn-download {
		align-self: stretch;
		padding: 0.8rem 1rem;
		background: linear-gradient(180deg, var(--mint), var(--mint-deep));
		color: #04140d;
		font-family: var(--font-body);
		font-size: 14px;
		font-weight: 600;
		border: none;
		border-radius: var(--r-pill);
		cursor: pointer;
		box-shadow:
			inset 0 1px 0 rgba(255, 255, 255, 0.4),
			0 12px 28px -12px var(--mint-glow);
		transition: filter 0.2s, transform 0.1s;
		word-break: break-all;
	}

	.btn-download:hover { filter: brightness(1.06); }

	.btn-download:active { transform: scale(0.99); }

	.btn-download:focus-visible {
		outline: 2px solid var(--mint);
		outline-offset: 3px;
	}

	.warning-box {
		margin-top: 1rem;
		padding: 0.8rem 1rem;
		border-radius: var(--r-field);
		font-size: 13px;
		line-height: 1.5;
		display: flex;
		align-items: flex-start;
		gap: 0.5rem;
		backdrop-filter: blur(16px);
		-webkit-backdrop-filter: blur(16px);
	}

	.warning-box p { margin: 0; }

	.warning-box.burn {
		background: rgba(255, 197, 107, 0.06);
		border: 1px solid rgba(255, 197, 107, 0.25);
		color: var(--warning);
	}

	.warning-box:not(.burn) {
		background: rgba(60, 242, 176, 0.05);
		border: 1px solid rgba(60, 242, 176, 0.18);
		color: var(--ink-dim);
	}

	/* --- State: Error --- */

	.error-card {
		text-align: center;
		background: var(--glass-bg);
		border: 1px solid rgba(255, 115, 115, 0.18);
		border-radius: var(--r-card);
		padding: 2.5rem 2rem;
		box-shadow: var(--glass-shadow);
		backdrop-filter: blur(24px);
		-webkit-backdrop-filter: blur(24px);
		animation: rise 0.4s ease both;
	}

	.error-icon-wrap { margin-bottom: 1rem; }

	.error-title {
		margin: 0 0 0.5rem;
		font-family: var(--font-display);
		font-size: 19px;
		font-weight: 600;
		color: var(--danger);
	}

	.error-detail {
		color: var(--ink-dim);
		font-size: 14px;
		margin: 0 0 1.5rem;
		line-height: 1.5;
	}

	/* --- Shared --- */

	.link-home {
		display: inline-block;
		margin-top: 1.5rem;
		color: var(--mint);
		font-size: 13px;
		font-weight: 500;
		text-decoration: none;
	}

	.link-home:hover { color: var(--mint-deep); }

	.link-home:focus-visible {
		outline: 2px solid var(--mint);
		outline-offset: 2px;
	}
</style>
