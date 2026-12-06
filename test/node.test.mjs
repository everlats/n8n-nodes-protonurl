// Le nœud exécuté avec un faux contexte n8n (helpers HTTP et binaires) face à une fausse API locale
// qui reproduit les réponses de api.protonurl.com.
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const { ProtonUrl } = require('../dist/nodes/ProtonUrl/ProtonUrl.node.js')

const KEY = 'test-key'
const store = new Map()
const proofs = new Map()
const received = []
let server
let baseUrl

before(async () => {
    server = createServer(async (req, res) => {
        const send = (status, body) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)) }
        let raw = ''
        for await (const c of req) raw += c
        const path = req.url
        if (path.startsWith('/deletion_proof/')) {
            const p = proofs.get(path.split('/')[2])
            return p ? send(200, { status: 'success', data: p }) : send(404, { status: 'error', message: 'Not found' })
        }
        if (req.headers.authorization !== `Bearer ${KEY}`) return send(401, { message: 'Invalid API key.' })
        if (path === '/create' && req.method === 'POST') {
            received.push(raw)
            const id = Math.random().toString(36).slice(2).padEnd(24, '0').slice(0, 24)
            store.set(id, JSON.parse(raw))
            return send(200, { url: `https://protonurl.com/en/${id}`, hash_url: id, e2e: true })
        }
        if (path.startsWith('/view/')) {
            const id = path.split('/')[2]
            const item = store.get(id)
            if (!item) return send(404, { message: 'Not found or already consumed.' })
            store.delete(id)
            proofs.set(id, { version: 2, url: id, hash: 'h', deleted_at: '2026-12-06 16:00:00', reason: 'read', signature: 'AAAA' })
            return send(200, { e2e: true, data: item.data, deleted_at: '2026-12-06 16:00:00' })
        }
        if (path === '/quota') return send(200, { plan: 'free', quota: 20, used: 3, remaining: 17, reset_date: '2027-01-01' })
        send(404, { message: 'nope' })
    })
    await new Promise((r) => server.listen(0, '127.0.0.1', r))
    baseUrl = `http://127.0.0.1:${server.address().port}`
})
after(() => server.close())

/** Faux IExecuteFunctions : paramètres par item, helpers HTTP réels (fetch), binaires en mémoire. */
function context(items, params, { apiKey = KEY, continueOnFail = false } = {}) {
    const http = async (opts, auth) => {
        const headers = { ...(opts.headers || {}) }
        if (auth) headers.Authorization = `Bearer ${apiKey}`
        const r = await fetch(opts.url, { method: opts.method || 'GET', headers, body: opts.body ? JSON.stringify(opts.body) : undefined })
        let body = null
        try { body = await r.json() } catch {}
        assert.ok(opts.returnFullResponse && opts.ignoreHttpStatusErrors)
        return { statusCode: r.status, body }
    }
    return {
        getInputData: () => items,
        getNodeParameter: (name, i, fallback) => {
            const p = typeof params === 'function' ? params(i) : params
            return name in p ? p[name] : fallback
        },
        getCredentials: async () => ({ apiKey, baseUrl }),
        getNode: () => ({ name: 'protonURL', type: 'n8n-nodes-protonurl.protonUrl', typeVersion: 1, parameters: {} }),
        continueOnFail: () => continueOnFail,
        helpers: {
            httpRequestWithAuthentication(cred, opts) { assert.equal(cred, 'protonUrlApi'); return http(opts, true) },
            httpRequest: (opts) => http(opts, false),
            assertBinaryData: (i, prop) => {
                const b = items[i].binary?.[prop]
                if (!b) throw new Error(`No binary data "${prop}"`)
                return b
            },
            getBinaryDataBuffer: async (i, prop) => Buffer.from(items[i].binary[prop].data, 'base64'),
            prepareBinaryData: async (buf, fileName, mimeType) => ({ data: buf.toString('base64'), fileName, mimeType }),
        },
    }
}
const run = (items, params, opts) => new ProtonUrl().execute.call(context(items, params, opts))

test('description : opérations, outil IA, identifiants', () => {
    const d = new ProtonUrl().description
    assert.equal(d.usableAsTool, true)
    assert.deepEqual(d.properties[0].options.map((o) => o.value).sort(), ['create', 'quota', 'read', 'status', 'verify'])
    assert.equal(d.credentials[0].name, 'protonUrlApi')
})

test('texte : créer, statut, ouvrir, statut, ré-ouvrir → erreur', async () => {
    const [[created]] = await run([{ json: {} }], { operation: 'create', source: 'text', text: 'TOP-SECRET-n8n', duration: 1, createOptions: {} })
    const url = created.json.url
    assert.match(url, /#[A-Za-z0-9_-]{43}$/)
    assert.ok(!received.at(-1).includes('TOP-SECRET-n8n') && !received.at(-1).includes(url.split('#')[1]))
    assert.equal(JSON.parse(received.at(-1)).duration, 1)

    assert.equal((await run([{ json: {} }], { operation: 'status', link: url }))[0][0].json.state, 'pending')
    const [[read]] = await run([{ json: {} }], { operation: 'read', link: url, readOptions: {} })
    assert.deepEqual(read.json, { text: 'TOP-SECRET-n8n', hasFile: false, fileName: null, fileSize: null })
    assert.equal(read.binary, undefined)
    assert.equal((await run([{ json: {} }], { operation: 'status', link: url }))[0][0].json.state, 'read')
    await assert.rejects(run([{ json: {} }], { operation: 'read', link: url }), /does not exist anymore/)
})

test('fichier binaire + mot de passe : aller-retour', async () => {
    const bytes = Buffer.from([7, 0, 255, 1])
    const items = [{ json: {}, binary: { data: { data: bytes.toString('base64'), fileName: 'contrat.pdf', mimeType: 'application/pdf' } } }]
    const [[c]] = await run(items, { operation: 'create', source: 'binary', binaryPropertyName: 'data', duration: 72, createOptions: { password: 'pw', message: 'voici' } })
    assert.equal(c.json.passwordProtected, true)
    assert.equal(JSON.parse(received.at(-1)).key, 1)
    const [[r]] = await run([{ json: {} }], { operation: 'read', link: c.json.url, outputBinaryPropertyName: 'fichier', readOptions: { password: 'pw' } })
    assert.equal(r.json.text, 'voici')
    assert.equal(r.json.fileName, 'contrat.pdf')
    assert.equal(r.binary.fichier.mimeType, 'application/pdf')
    assert.deepEqual([...Buffer.from(r.binary.fichier.data, 'base64')], [...bytes])
})

test('plusieurs items et continueOnFail', async () => {
    const items = [{ json: {} }, { json: {} }]
    const texts = ['un', '']
    const [res] = await run(items, (i) => ({ operation: 'create', source: 'text', text: texts[i], duration: 72 }), { continueOnFail: true })
    assert.equal(res.length, 2)
    assert.match(res[0].json.url, /^https:\/\/protonurl\.com\//)
    assert.equal(res[1].json.error, 'The text is empty.')
    assert.deepEqual(res.map((r) => r.pairedItem.item), [0, 1])
})

test('erreurs : lien incomplet (aucun appel), mauvais mot de passe, clé refusée', async () => {
    const before = received.length
    await assert.rejects(run([{ json: {} }], { operation: 'read', link: 'https://protonurl.com/en/abcdefghij0123456789klmn' }), /incomplete/)
    await assert.rejects(run([{ json: {} }], { operation: 'status', link: 'https://example.com/x' }), /not a protonURL link/)
    const [[c]] = await run([{ json: {} }], { operation: 'create', source: 'text', text: 's', duration: 72, createOptions: { password: 'bon' } })
    await assert.rejects(run([{ json: {} }], { operation: 'read', link: c.json.url, readOptions: { password: 'mauvais' } }), /wrong password/)
    await assert.rejects(run([{ json: {} }], { operation: 'quota' }, { apiKey: 'faux' }), /refused the API key/)
    assert.equal(received.length, before + 1)
})

test('verify et quota', async () => {
    const [[c]] = await run([{ json: {} }], { operation: 'create', source: 'text', text: 'x', duration: 72 })
    assert.deepEqual((await run([{ json: {} }], { operation: 'verify', link: c.json.url }))[0][0].json, { found: false, valid: false, signed: false, proof: null })
    await run([{ json: {} }], { operation: 'read', link: c.json.url })
    const v = (await run([{ json: {} }], { operation: 'verify', link: c.json.url }))[0][0].json
    assert.equal(v.found, true)
    assert.equal(v.signed, true)
    assert.equal(v.valid, false) // fausse signature de la fausse API
    assert.equal((await run([{ json: {} }], { operation: 'quota' }))[0][0].json.remaining, 17)
})
