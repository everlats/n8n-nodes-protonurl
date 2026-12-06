# n8n-nodes-protonurl

n8n community node for [protonURL](https://protonurl.com): share passwords, API keys and files through **one-time, end-to-end encrypted links**, right from your workflows.

- Content is encrypted **inside n8n** (AES-256-GCM) before it is sent. protonURL only stores encrypted data; the key stays after the `#` of the link and never reaches the server.
- A link opens **once**, then the content is deleted. If nobody opens it, it expires (1 hour to 1 year).
- Every deletion produces a **signed proof** (ECDSA P-256) that the node can verify.
- Links are compatible with protonurl.com, the [`protonurl` CLI and SDK](https://www.npmjs.com/package/protonurl) and the [MCP server](https://www.npmjs.com/package/@protonurl/mcp).
- The node can be used as a tool by n8n AI agents.

## Installation

In n8n: **Settings → Community Nodes → Install**, then enter `n8n-nodes-protonurl`. See the [n8n documentation](https://docs.n8n.io/integrations/community-nodes/installation/).

## Credentials

Create a **protonURL API** credential with your API key. A [free key](https://protonurl.com/en/free-trial.html) gives 20 calls per month; creating and opening a link use one call each. Checking a status or a proof is free.

## Operations

| Operation | What it does |
|---|---|
| **Create Link** | Encrypts a text or a binary file (with an optional message and password) and returns the one-time `url`. |
| **Open Link** | Decrypts a link and returns `text`, plus the file as binary data. **The link is destroyed.** |
| **Get Status** | `pending`, `read` or `expired`, with the deletion date. Does not open the link. |
| **Verify Deletion Proof** | Fetches the deletion proof and checks its signature. |
| **Get Quota** | Plan and remaining API calls. |

## Examples

- **Onboarding**: when a new employee is added to your HR tool, generate their first password, then email them a one-time link instead of the password.
- **Client handover**: when a project is marked as delivered, send the access codes to the client through a one-time link, then check later that the link was opened.
- **Secure intake**: receive a protonURL link in a form or by email, open it in n8n and store the file directly where it belongs.

## Security notes

- The full link (with the part after `#`) grants access. Treat the `url` output as a secret.
- n8n keeps execution data: the output of **Open Link** (the decrypted content) and of **Create Link** (the link) end up in the execution log. For sensitive workflows, turn off saving successful executions in the workflow settings.
- A wrong password destroys the link too.

## Compatibility

Tested with n8n 2.x. Requires n8n's Node.js runtime (20 or later). No runtime dependencies.

## Resources

- [protonURL integrations](https://protonurl.com/en/integrations.html)
- [API documentation](https://protonurl.com/api-docs.html)
- [Trust & security](https://protonurl.com/en/trust-and-security.html)

## License

MIT
