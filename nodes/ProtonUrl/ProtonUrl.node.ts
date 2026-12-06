import {
	NodeConnectionTypes,
	NodeOperationError,
	type IDataObject,
	type IExecuteFunctions,
	type IHttpRequestOptions,
	type INodeExecutionData,
	type INodeType,
	type INodeTypeDescription,
} from 'n8n-workflow';

import { decryptPayload, encryptPayload, fromBase64Url, parseLink, verifyProof, type DeletionProof } from './crypto';

const CREDENTIALS = 'protonUrlApi';

const DURATIONS = [
	{ name: '1 Hour', value: 1 },
	{ name: '3 Days', value: 72 },
	{ name: '7 Days', value: 168 },
	{ name: '31 Days', value: 744 },
	{ name: '6 Months', value: 4464 },
	{ name: '1 Year', value: 8760 },
];

interface ApiResponse {
	statusCode: number;
	body: IDataObject;
}

export class ProtonUrl implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'protonURL',
		name: 'protonUrl',
		icon: { light: 'file:protonUrl.svg', dark: 'file:protonUrl.svg' },
		group: ['transform'],
		version: 1,
		subtitle: '={{$parameter["operation"]}}',
		description: 'Share secrets and files through one-time, end-to-end encrypted links',
		defaults: { name: 'protonURL' },
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		usableAsTool: true,
		credentials: [{ name: CREDENTIALS, required: true }],
		properties: [
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				default: 'create',
				options: [
					{
						name: 'Create Link',
						value: 'create',
						action: 'Create a link that opens once',
						description: 'Encrypt a text or a file in n8n and get a link that can be opened only once',
					},
					{
						name: 'Get Quota',
						value: 'quota',
						action: 'Get the API quota',
						description: 'Plan and remaining API calls of the key',
					},
					{
						name: 'Get Status',
						value: 'status',
						action: 'Get the status of a link',
						description: 'Whether a link was opened or expired. Does not open it and uses no quota.',
					},
					{
						name: 'Open Link',
						value: 'read',
						action: 'Open a link and destroy it',
						description: 'Decrypt the content of a link. The link is destroyed: nobody can open it again.',
					},
					{
						name: 'Verify Deletion Proof',
						value: 'verify',
						action: 'Verify the deletion proof of a link',
						description: 'Check the signed proof that the content was deleted. Uses no quota.',
					},
				],
			},

			// ── Create ──────────────────────────────────────────────────────────────
			{
				displayName: 'Content',
				name: 'source',
				type: 'options',
				default: 'text',
				displayOptions: { show: { operation: ['create'] } },
				options: [
					{ name: 'Text', value: 'text' },
					{ name: 'File (Binary Data)', value: 'binary' },
				],
			},
			{
				displayName: 'Text',
				name: 'text',
				type: 'string',
				typeOptions: { rows: 4 },
				default: '',
				required: true,
				displayOptions: { show: { operation: ['create'], source: ['text'] } },
				description: 'The secret to share. It is encrypted here, in n8n, before being sent.',
			},
			{
				displayName: 'Input Binary Field',
				name: 'binaryPropertyName',
				type: 'string',
				default: 'data',
				required: true,
				displayOptions: { show: { operation: ['create'], source: ['binary'] } },
				description: 'Name of the binary property that holds the file to share',
			},
			{
				displayName: 'Lifetime',
				name: 'duration',
				type: 'options',
				default: 72,
				options: DURATIONS,
				displayOptions: { show: { operation: ['create'] } },
				description: 'How long the link stays available if nobody opens it',
			},
			{
				displayName: 'Options',
				name: 'createOptions',
				type: 'collection',
				placeholder: 'Add Option',
				default: {},
				displayOptions: { show: { operation: ['create'] } },
				options: [
					{
						displayName: 'Message',
						name: 'message',
						type: 'string',
						typeOptions: { rows: 2 },
						default: '',
						description: 'Text shown with the file (file content only)',
					},
					{
						displayName: 'Password',
						name: 'password',
						type: 'string',
						typeOptions: { password: true },
						default: '',
						description: 'Extra password required to open the link. Send it through another channel than the link.',
					},
				],
			},

			// ── Open, status, verify ────────────────────────────────────────────────
			{
				displayName: 'Link',
				name: 'link',
				type: 'string',
				default: '',
				required: true,
				placeholder: 'https://protonurl.com/en/abc…#key',
				displayOptions: { show: { operation: ['read', 'status', 'verify'] } },
				description: 'The protonURL link. To open it, include the part after "#".',
			},
			{
				displayName:
					'Opening destroys the link. The decrypted content is then kept in this workflow\'s execution data: consider turning off "Save successful production executions" in the workflow settings.',
				name: 'readNotice',
				type: 'notice',
				default: '',
				displayOptions: { show: { operation: ['read'] } },
			},
			{
				displayName: 'Output Binary Field',
				name: 'outputBinaryPropertyName',
				type: 'string',
				default: 'data',
				displayOptions: { show: { operation: ['read'] } },
				description: 'Name of the binary property to write the file to, if the link contains one',
			},
			{
				displayName: 'Options',
				name: 'readOptions',
				type: 'collection',
				placeholder: 'Add Option',
				default: {},
				displayOptions: { show: { operation: ['read'] } },
				options: [
					{
						displayName: 'Password',
						name: 'password',
						type: 'string',
						typeOptions: { password: true },
						default: '',
						description: 'Password of the link, if it has one. A wrong password destroys the link too.',
					},
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const out: INodeExecutionData[] = [];
		const credentials = await this.getCredentials(CREDENTIALS);
		const baseUrl = String(credentials.baseUrl || 'https://api.protonurl.com').replace(/\/+$/, '');

		const api = async (path: string, options: Partial<IHttpRequestOptions> = {}, auth = true): Promise<ApiResponse> => {
			const request: IHttpRequestOptions = {
				method: 'GET',
				url: baseUrl + path,
				json: true,
				returnFullResponse: true,
				ignoreHttpStatusErrors: true,
				headers: { Accept: 'application/json' },
				...options,
			};
			const res = auth
				? await this.helpers.httpRequestWithAuthentication.call(this, CREDENTIALS, request)
				: await this.helpers.httpRequest(request);
			return { statusCode: res.statusCode, body: (res.body ?? {}) as IDataObject };
		};

		const apiError = (res: ApiResponse, itemIndex: number) => {
			const message = String(res.body?.message || `HTTP ${res.statusCode}`);
			if (res.statusCode === 401 || res.statusCode === 403) {
				return new NodeOperationError(this.getNode(), `protonURL refused the API key: ${message}`, { itemIndex });
			}
			if (res.statusCode === 404) {
				return new NodeOperationError(this.getNode(), 'This link does not exist anymore: it was already opened, or it expired.', { itemIndex });
			}
			if (res.statusCode === 429) {
				return new NodeOperationError(this.getNode(), `API quota exceeded: ${message}`, { itemIndex });
			}
			return new NodeOperationError(this.getNode(), `protonURL API error (${res.statusCode}): ${message}`, { itemIndex });
		};

		const getLink = (i: number) => {
			const link = parseLink(this.getNodeParameter('link', i) as string);
			if (!link) throw new NodeOperationError(this.getNode(), 'This is not a protonURL link.', { itemIndex: i });
			return link;
		};

		const proofOf = async (id: string, i: number): Promise<DeletionProof | null> => {
			const res = await api(`/deletion_proof/${id}`, {}, false);
			if (res.statusCode === 404) return null;
			if (res.statusCode >= 400) throw apiError(res, i);
			return res.body.status === 'success' ? (res.body.data as unknown as DeletionProof) : null;
		};

		for (let i = 0; i < items.length; i++) {
			try {
				const operation = this.getNodeParameter('operation', i) as string;

				if (operation === 'create') {
					const source = this.getNodeParameter('source', i) as string;
					const duration = this.getNodeParameter('duration', i) as number;
					const opts = this.getNodeParameter('createOptions', i, {}) as { password?: string; message?: string };
					const password = opts.password || '';

					let payload: Parameters<typeof encryptPayload>[0];
					if (source === 'binary') {
						const prop = this.getNodeParameter('binaryPropertyName', i) as string;
						const meta = this.helpers.assertBinaryData(i, prop);
						const buffer = await this.helpers.getBinaryDataBuffer(i, prop);
						payload = {
							text: opts.message || '',
							fileBytes: new Uint8Array(buffer),
							fileName: meta.fileName || 'file',
							fileType: meta.mimeType || 'application/octet-stream',
						};
					} else {
						const text = this.getNodeParameter('text', i) as string;
						if (text.trim() === '') throw new NodeOperationError(this.getNode(), 'The text is empty.', { itemIndex: i });
						payload = { text };
					}

					const { blob, keyText } = await encryptPayload({ ...payload, password });
					const res = await api('/create', {
						method: 'POST',
						headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
						body: { e2e: true, data: Buffer.from(blob).toString('base64'), duration, key: password ? 1 : 0 },
					});
					if (res.statusCode >= 400 || !res.body.url) throw apiError(res, i);
					const url = String(res.body.url);
					out.push({
						json: {
							url: `${url}#${keyText}`,
							id: parseLink(url)?.id ?? res.body.hash_url ?? null,
							expiresInHours: duration,
							passwordProtected: !!password,
						},
						pairedItem: { item: i },
					});
				} else if (operation === 'read') {
					const link = getLink(i);
					const opts = this.getNodeParameter('readOptions', i, {}) as { password?: string };
					const password = opts.password || '';
					const outputProp = (this.getNodeParameter('outputBinaryPropertyName', i, 'data') as string) || 'data';
					// Checked before calling the API: opening the link destroys it
					const raw = link.e2e ? fromBase64Url(link.keyText || '') : null;
					if (link.e2e && !raw) {
						throw new NodeOperationError(this.getNode(), 'The link is incomplete: the key after "#" is missing or damaged.', { itemIndex: i });
					}

					const res = await api(`/view/${link.id}`, {
						headers: { Accept: 'application/json', ...(!link.e2e && password ? { 'X-Secret-Key': password } : {}) },
					});
					if (res.statusCode >= 400) throw apiError(res, i);

					let text = '';
					let file: { bytes: Uint8Array; name: string | null; type: string | null } | null = null;
					if (res.body.e2e) {
						try {
							const dec = await decryptPayload(new Uint8Array(Buffer.from(String(res.body.data), 'base64')), raw as Uint8Array, password);
							text = dec.header.text || '';
							if (dec.header.name || dec.fileBytes.length) {
								file = { bytes: dec.fileBytes, name: dec.header.name, type: dec.header.type };
							}
						} catch {
							throw new NodeOperationError(
								this.getNode(),
								'The link was opened (and is now destroyed) but could not be decrypted: wrong password or damaged key.',
								{ itemIndex: i },
							);
						}
					} else {
						text = String(res.body.text ?? '');
						const f = res.body.file as IDataObject | null;
						if (f) file = { bytes: new Uint8Array(Buffer.from(String(f.data), 'base64')), name: (f.name as string) ?? null, type: (f.mime_type as string) ?? null };
					}

					const item: INodeExecutionData = {
						json: { text, hasFile: !!file, fileName: file?.name ?? null, fileSize: file?.bytes.length ?? null },
						pairedItem: { item: i },
					};
					if (file) {
						item.binary = {
							[outputProp]: await this.helpers.prepareBinaryData(
								Buffer.from(file.bytes),
								file.name || 'protonurl-file',
								file.type || 'application/octet-stream',
							),
						};
					}
					out.push(item);
				} else if (operation === 'status') {
					const link = getLink(i);
					const proof = await proofOf(link.id, i);
					out.push({
						json: proof
							? { state: proof.reason, deletedAt: proof.deleted_at }
							: { state: 'pending', deletedAt: null },
						pairedItem: { item: i },
					});
				} else if (operation === 'verify') {
					const link = getLink(i);
					const proof = await proofOf(link.id, i);
					out.push({
						json: proof
							? { found: true, ...(await verifyProof(proof)), proof: proof as unknown as IDataObject }
							: { found: false, valid: false, signed: false, proof: null },
						pairedItem: { item: i },
					});
				} else if (operation === 'quota') {
					const res = await api('/quota');
					if (res.statusCode >= 400) throw apiError(res, i);
					out.push({ json: res.body, pairedItem: { item: i } });
				} else {
					throw new NodeOperationError(this.getNode(), `Unknown operation "${operation}"`, { itemIndex: i });
				}
			} catch (error) {
				if (this.continueOnFail()) {
					out.push({ json: { error: (error as Error).message }, pairedItem: { item: i } });
					continue;
				}
				// NodeOperationError renvoie l'erreur d'origine si c'en est déjà une
				throw new NodeOperationError(this.getNode(), error as Error, { itemIndex: i });
			}
		}
		return [out];
	}
}
