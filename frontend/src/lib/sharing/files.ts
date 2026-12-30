export const MAX_FILE_BYTES = 1_048_576;

export interface SharedFile {
	name: string;
	mime: string;
	bytes: ArrayBuffer;
}

export function formatBytes(n: number): string {
	if (n < 1024) return `${n} B`;
	if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
	return `${(n / 1024 / 1024).toFixed(2)} MiB`;
}

export function rawFile(bytes: ArrayBuffer): SharedFile {
	return { name: 'secret.bin', mime: 'application/octet-stream', bytes };
}

export function bytesToBase64(buf: ArrayBuffer): string {
	const bytes = new Uint8Array(buf);
	let binary = '';
	for (let i = 0; i < bytes.length; i += 0x8000) {
		binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
	}
	return btoa(binary);
}

function validMetadata(name: string, mime: string): boolean {
	const encoder = new TextEncoder();
	return name.length > 0 && mime.length > 0 && encoder.encode(name).length <= 255 && encoder.encode(mime).length <= 255;
}

export class FileMetadataError extends Error {
	constructor() {
		super('Use a filename and media type of at most 255 bytes each.');
	}
}

export async function fileEnvelope(file: File, legacy: boolean) {
	const mime = file.type || 'application/octet-stream';
	if (!validMetadata(file.name, mime)) throw new FileMetadataError();
	return {
		kind: 'file',
		type: legacy ? undefined : 'file',
		name: file.name,
		mime,
		size: file.size,
		data: bytesToBase64(await file.arrayBuffer())
	};
}

export function parseFile(obj: unknown, legacy = false): SharedFile {
	if (
		!obj || typeof obj !== 'object' ||
		!('name' in obj) || typeof obj.name !== 'string' ||
		!('mime' in obj) || typeof obj.mime !== 'string' ||
		!('data' in obj) || typeof obj.data !== 'string' ||
		!('size' in obj) || typeof obj.size !== 'number' ||
		!Number.isInteger(obj.size) || obj.size < 0 || obj.size > MAX_FILE_BYTES ||
		obj.data.length !== Math.ceil(obj.size / 3) * 4
	) throw new Error('Invalid file');

	if (!legacy && !validMetadata(obj.name, obj.mime)) throw new FileMetadataError();
	const binary = atob(obj.data);
	if (binary.length !== obj.size || btoa(binary) !== obj.data) throw new Error('Invalid file data');
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);

	const name = obj.name.replace(/[\/\\:*?"<>|\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, '_').trim();
	return {
		name: name && !/^\.+$/.test(name) ? name : 'secret.bin',
		mime: obj.mime || 'application/octet-stream',
		bytes: bytes.buffer
	};
}

// The file sender controls MIME metadata. Always download as opaque bytes.
export function downloadFile(file: SharedFile) {
	const a = document.createElement('a');
	a.download = file.name;
	const url = URL.createObjectURL(new Blob([file.bytes], { type: 'application/octet-stream' }));
	try {
		a.href = url;
		document.body.appendChild(a);
		a.click();
	} finally {
		a.remove();
		setTimeout(() => URL.revokeObjectURL(url), 1000);
	}
}
