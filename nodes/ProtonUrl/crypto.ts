// End-to-end encryption, identical to protonurl.com and to the "protonurl" npm package (sdk/src/crypto.js
// and sdk/src/proof.js in the protonURL repository). Copied here because n8n community nodes must not have
// runtime dependencies; test/compat.test.mjs checks that both implementations stay interoperable.
//
// Blob sent to the server: [version, 1 byte][IV, 12 bytes][ciphertext + GCM tag]
// Plaintext:               [header length, 4 bytes big-endian][JSON header][file bytes]
// Key:                     32 random bytes, base64url (43 characters) after the "#" of the link; never sent.
// With a password:         AES key = PBKDF2-SHA-256(password, salt = link key, 310,000 iterations).

import { webcrypto } from 'crypto';

const PAYLOAD_VERSION = 1;
const PBKDF2_ITERATIONS = 310000;
const subtle = webcrypto.subtle;

export interface PayloadHeader {
	v: number;
	text: string;
	name: string | null;
	type: string | null;
}

export const toBase64Url = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url');

/** Link key (43 base64url characters) to 32 bytes, or null if invalid. */
export function fromBase64Url(str: string): Uint8Array | null {
	if (!/^[A-Za-z0-9_-]{43}$/.test(str)) return null;
	return new Uint8Array(Buffer.from(str, 'base64url'));
}

async function deriveKey(raw: Uint8Array, password: string) {
	if (!password) {
		return subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
	}
	const base = await subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
	return subtle.deriveKey(
		{ name: 'PBKDF2', salt: raw, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
		base,
		{ name: 'AES-GCM', length: 256 },
		false,
		['encrypt', 'decrypt'],
	);
}

export async function encryptPayload(input: {
	text?: string;
	fileBytes?: Uint8Array | null;
	fileName?: string | null;
	fileType?: string | null;
	password?: string;
}): Promise<{ blob: Uint8Array; keyText: string }> {
	const { text = '', fileBytes = null, fileName = null, fileType = null, password = '' } = input;
	const raw = webcrypto.getRandomValues(new Uint8Array(32));
	const body = fileBytes ?? new Uint8Array(0);
	const header = new TextEncoder().encode(
		JSON.stringify({
			v: PAYLOAD_VERSION,
			text,
			name: fileBytes ? fileName : null,
			type: fileBytes ? fileType || 'application/octet-stream' : null,
		}),
	);

	const plain = new Uint8Array(4 + header.length + body.length);
	new DataView(plain.buffer).setUint32(0, header.length);
	plain.set(header, 4);
	plain.set(body, 4 + header.length);

	const iv = webcrypto.getRandomValues(new Uint8Array(12));
	const key = await deriveKey(raw, password);
	const cipher = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));

	const blob = new Uint8Array(1 + 12 + cipher.length);
	blob[0] = PAYLOAD_VERSION;
	blob.set(iv, 1);
	blob.set(cipher, 13);
	return { blob, keyText: toBase64Url(raw) };
}

/** Decrypts a blob. Throws if the key or password is wrong. */
export async function decryptPayload(
	blob: Uint8Array,
	raw: Uint8Array,
	password = '',
): Promise<{ header: PayloadHeader; fileBytes: Uint8Array }> {
	if (blob[0] !== PAYLOAD_VERSION) throw new Error('Unsupported payload version');
	const key = await deriveKey(raw, password);
	const plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: blob.slice(1, 13) }, key, blob.slice(13)));
	const headerLength = new DataView(plain.buffer).getUint32(0);
	const header = JSON.parse(new TextDecoder().decode(plain.slice(4, 4 + headerLength))) as PayloadHeader;
	return { header, fileBytes: plain.slice(4 + headerLength) };
}

/**
 * Splits a protonURL link: id (24 characters for an end-to-end link, 64 hex characters for a legacy
 * server-side encrypted link) and the optional key after "#". A bare id is accepted too.
 */
export function parseLink(link: string): { id: string; keyText: string | null; e2e: boolean } | null {
	const s = String(link).trim();
	const m =
		s.match(/^(?:https?:\/\/)?(?:www\.)?protonurl\.com\/(?:[a-z]{2}\/)?([a-z0-9]{24}|[a-f0-9]{64})(?:#([A-Za-z0-9_-]+))?$/) ||
		s.match(/^([a-z0-9]{24}|[a-f0-9]{64})(?:#([A-Za-z0-9_-]+))?$/);
	if (!m) return null;
	return { id: m[1], keyText: m[2] ?? null, e2e: m[1].length === 24 };
}

// ── Deletion proofs (v2: ECDSA P-256 / SHA-256 over "url|hash|deleted_at|reason") ──────────────────
export const PROOF_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbJLP9N41IZFPf7KDmZ1SA6diznyN
IN0eXqw5ZB9+6ECiswfeB1FP2bPCBn05kAyAhzyHrQhXWBZ3zokZmyOpgg==
-----END PUBLIC KEY-----`;

export interface DeletionProof {
	version?: number | string;
	url: string;
	hash: string;
	deleted_at: string;
	reason: string;
	signature?: string;
}

// openssl_sign produces a DER signature; WebCrypto expects r || s (64 bytes).
function derToRaw(der: Uint8Array): Uint8Array {
	if (der.length === 64) return der;
	if (der[0] !== 0x30) throw new Error('Invalid signature encoding');
	let i = 2;
	if (der[1] & 0x80) i += der[1] & 0x7f;
	const out = new Uint8Array(64);
	for (const off of [0, 32]) {
		if (der[i] !== 0x02) throw new Error('Invalid signature encoding');
		const len = der[i + 1];
		let v = der.subarray(i + 2, i + 2 + len);
		while (v.length > 32 && v[0] === 0) v = v.subarray(1);
		if (v.length > 32) throw new Error('Invalid signature encoding');
		out.set(v, off + 32 - v.length);
		i += 2 + len;
	}
	return out;
}

export async function verifyProof(p: DeletionProof): Promise<{ valid: boolean; signed: boolean }> {
	if (Number(p.version) !== 2 || !p.signature) return { valid: false, signed: false };
	try {
		const der = Buffer.from(PROOF_PUBLIC_KEY_PEM.replace(/-----[^-]+-----|\s/g, ''), 'base64');
		const key = await subtle.importKey('spki', der, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
		const valid = await subtle.verify(
			{ name: 'ECDSA', hash: 'SHA-256' },
			key,
			derToRaw(new Uint8Array(Buffer.from(p.signature, 'base64'))),
			new TextEncoder().encode([p.url, p.hash, p.deleted_at, p.reason].join('|')),
		);
		return { valid, signed: true };
	} catch {
		return { valid: false, signed: true };
	}
}
