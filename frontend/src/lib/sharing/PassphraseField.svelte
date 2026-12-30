<script lang="ts">
	let {
		id,
		label = 'Passphrase',
		value = $bindable(''),
		disabled = false
	}: {
		id: string;
		label?: string;
		value: string;
		disabled?: boolean;
	} = $props();
</script>

<label for={id}>{label}</label>
<input {id} type="password" autocomplete="off" bind:value {disabled} required />

<style>
	label {
		display: block;
		text-align: left;
		color: var(--ink-dim);
		font-size: 13px;
		margin: 0.8rem 0 0.3rem;
	}

	input {
		background: rgba(0, 0, 0, 0.3);
		color: var(--ink);
		border: 1px solid var(--line-strong);
		border-radius: var(--r-field);
		font: 16px var(--font-mono);
		padding: 0.75rem;
		width: 100%;
	}

	input:focus-visible {
		outline: 2px solid var(--mint);
		outline-offset: 2px;
	}
</style>
