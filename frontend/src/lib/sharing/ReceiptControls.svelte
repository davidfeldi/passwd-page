<script lang="ts">
	import { onDestroy } from 'svelte';
	import { ApiError, revokeSecret, type Receipt } from '../api';
	import { readReceipt, revokeErrorMessage, saveReceipt } from './receipt';

	let { receipt, disabled = false, onrevoked, onunconfirmed }: {
		receipt?: Receipt;
		disabled?: boolean;
		onrevoked: () => void;
		onunconfirmed?: () => void;
	} = $props();

	let dialog: HTMLDialogElement;
	let target = $state<Receipt>();
	let fileError = $state('');
	let revokeError = $state('');
	let unavailable = $state(false);
	let revoking = $state(false);
	let active: AbortController | undefined;

	function clear() {
		active?.abort();
		active = undefined;
		target = undefined;
		fileError = '';
		revokeError = '';
		unavailable = false;
		revoking = false;
		dialog?.close();
	}
	onDestroy(clear);

	function showConfirmation(receipt: Receipt) {
		fileError = '';
		target = receipt;
		dialog.showModal();
	}

	function chooseReceipt() {
		clear();
		const controller = active = new AbortController();
		// CLI and MCP receipts can have any filename. Validate the content locally.
		const picker = document.createElement('input');
		picker.type = 'file';
		picker.hidden = true;
		picker.id = 'receipt-input';
		picker.oncancel = () => picker.remove();
		controller.signal.addEventListener('abort', () => picker.remove(), { once: true });
		picker.onchange = async () => {
			const file = picker.files?.[0];
			picker.value = '';
			picker.remove();
			if (!file || controller.signal.aborted) return;
			try {
				const imported = await readReceipt(file);
				if (!controller.signal.aborted && !disabled) showConfirmation(imported);
			} catch {
				if (!controller.signal.aborted) fileError = 'Choose a valid receipt for this site.';
			}
		};
		document.body.appendChild(picker);
		picker.click();
	}

	function download() {
		if (!receipt) return;
		fileError = '';
		try {
			saveReceipt(receipt);
		} catch {
			fileError = 'Could not download the receipt. Try again before leaving this tab.';
		}
	}

	async function revoke() {
		if (!target || revoking || unavailable) return;
		const controller = active = new AbortController();
		revoking = true;
		revokeError = '';
		// A stalled connection must not trap the sender inside the dialog.
		const timeout = setTimeout(() => controller.abort(), 15_000);
		try {
			await revokeSecret(target, controller.signal);
		} catch (error) {
			if (active !== controller) return;
			revoking = false;
			unavailable = error instanceof ApiError && error.status === 404;
			revokeError = revokeErrorMessage(error);
			// The rate limiter rejects the request before it can delete anything.
			if (!(error instanceof ApiError && error.status === 429)) onunconfirmed?.();
			return;
		} finally {
			clearTimeout(timeout);
		}
		if (controller.signal.aborted) return;
		clear();
		onrevoked();
	}
</script>

<svelte:window onpagehide={clear} />

{#if receipt}
	<section class="sender-actions" aria-label="Sender controls">
		<p><strong>Keep your receipt private.</strong> Anyone with it can revoke this link until expiry. Save it before leaving this page to revoke later.</p>
		<div class="actions">
			<button type="button" onclick={download}>Save receipt</button>
			<button type="button" class="danger" onclick={() => receipt && showConfirmation(receipt)}>Revoke link</button>
		</div>
	</section>
{:else}
	<div class="open">
		<span>Have a cancellation receipt?</span>
		<button type="button" {disabled} onclick={chooseReceipt}>Open receipt…</button>
	</div>
{/if}
{#if fileError}<p role="alert">{fileError}</p>{/if}

<dialog bind:this={dialog} aria-labelledby="confirm-title" aria-describedby="consequences"
	oncancel={(event) => { event.preventDefault(); if (!revoking) clear(); }}>
	<h2 id="confirm-title">Revoke this link?</h2>
	<p id="consequences">Future retrievals will stop. Anyone who already saved a copy keeps it.</p>
	{#if target}<code>{target.id}</code>{/if}
	{#if revokeError}<p role="alert">{revokeError}</p>{/if}
	<div class="actions">
		<button type="button" disabled={revoking} onclick={clear}>{revokeError ? 'Close' : 'Keep link'}</button>
		{#if !unavailable}
			<button type="button" class="danger" disabled={revoking} onclick={revoke}>
				{revoking ? 'Revoking…' : 'Confirm revocation'}
			</button>
		{/if}
	</div>
</dialog>

<style>
	.sender-actions, .open, dialog, p {
		color: var(--ink-dim);
		font: 14px/1.6 var(--font-body);
	}

	.sender-actions {
		margin: 1rem 0;
		padding: 1rem 0;
		border-block: 1px solid var(--line-strong);
	}

	strong, h2 { color: var(--ink); }

	.open, .actions {
		display: flex;
		gap: 0.75rem;
		align-items: center;
		justify-content: center;
		flex-wrap: wrap;
		margin-top: 1rem;
	}

	button {
		padding: 0.65rem 1rem;
		min-height: 44px;
		border-radius: var(--r-pill);
		border: 1px solid var(--line-strong);
		color: var(--ink);
		background: var(--glass-bg);
		font: 500 14px var(--font-body);
		cursor: pointer;
	}

	.actions button { flex: 1 0 auto; }
	.open button { color: var(--mint); }
	button:hover:not(:disabled) { border-color: currentColor; }
	button:disabled { opacity: 0.6; cursor: wait; }

	.danger {
		color: var(--danger);
		border-color: rgba(255, 115, 115, 0.32);
		background: rgba(255, 115, 115, 0.06);
	}

	[role="alert"] { margin-top: 0.75rem; color: var(--danger); }

	dialog {
		width: min(420px, 100% - 2rem);
		margin: auto;
		padding: 1.5rem;
		border-radius: var(--r-card);
		background: var(--bg-2);
		border: 1px solid var(--line-strong);
		box-shadow: var(--glass-shadow);
	}

	dialog::backdrop { background: rgba(0, 0, 0, 0.78); }

	h2 {
		font: 600 21px var(--font-display);
		margin-bottom: 0.5rem;
	}

	code {
		display: block;
		font: 13px var(--font-mono);
		overflow-wrap: anywhere;
		margin-top: 1rem;
	}
</style>
