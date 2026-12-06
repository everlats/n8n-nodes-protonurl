import type {
	IAuthenticateGeneric,
	Icon,
	ICredentialTestRequest,
	ICredentialType,
	INodeProperties,
} from 'n8n-workflow';

export class ProtonUrlApi implements ICredentialType {
	name = 'protonUrlApi';

	displayName = 'protonURL API';

	icon: Icon = { light: 'file:protonUrl.svg', dark: 'file:protonUrl.svg' };

	documentationUrl = 'https://protonurl.com/api-docs.html';

	properties: INodeProperties[] = [
		{
			displayName: 'API Key',
			name: 'apiKey',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
			description: 'Get a free key (20 calls per month) at https://protonurl.com/en/free-trial.html',
		},
		{
			displayName: 'API URL',
			name: 'baseUrl',
			type: 'string',
			default: 'https://api.protonurl.com',
			description: 'Leave the default unless told otherwise',
		},
	];

	authenticate: IAuthenticateGeneric = {
		type: 'generic',
		properties: {
			headers: {
				Authorization: '=Bearer {{$credentials.apiKey}}',
			},
		},
	};

	test: ICredentialTestRequest = {
		request: {
			baseURL: '={{$credentials.baseUrl}}',
			url: '/quota',
		},
	};
}
