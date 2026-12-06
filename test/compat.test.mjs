// Le chiffrement copié dans le nœud doit rester interopérable avec le paquet protonurl (sdk/ du dépôt),
// lui-même testé contre le code du site.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { existsSync } from 'node:fs'

// Ce test n'a de sens que dans le dépôt protonURL complet (dossier sdk/ voisin) ; ignoré ailleurs.
const sdkPath = new URL('../../sdk/src/index.js', import.meta.url)
const sdk = existsSync(sdkPath) ? await import(sdkPath) : null
const opts = { skip: sdk ? false : 'sdk/ not available (standalone repository)' }

const node = createRequire(import.meta.url)('../dist/nodes/ProtonUrl/crypto.js')

test('nœud → SDK et SDK → nœud, avec fichier et mot de passe', opts, async () => {
    for (const password of ['', 'pw é']) {
        const a = await node.encryptPayload({ text: 'note ✓', fileBytes: new Uint8Array([0, 1, 255]), fileName: 'k.bin', password })
        const da = await sdk.decryptPayload(a.blob, sdk.fromBase64Url(a.keyText), password)
        assert.equal(da.header.text, 'note ✓'); assert.equal(da.header.name, 'k.bin'); assert.deepEqual([...da.fileBytes], [0, 1, 255])

        const b = await sdk.encryptPayload({ text: 'secret', password })
        const db = await node.decryptPayload(b.blob, node.fromBase64Url(b.keyText), password)
        assert.equal(db.header.text, 'secret'); assert.equal(db.fileBytes.length, 0)
    }
})

test('parseLink et clé publique identiques au SDK', opts, () => {
    for (const l of ['https://protonurl.com/fr/abcdefghij0123456789klmn#' + 'A'.repeat(43), 'a'.repeat(64), 'https://x.com/y']) {
        assert.deepEqual(node.parseLink(l), sdk.parseLink(l))
    }
    assert.equal(node.PROOF_PUBLIC_KEY_PEM, sdk.PROOF_PUBLIC_KEY_PEM)
})

test('vraie preuve de prod : valide, et invalide si modifiée', async () => {
    const p = { version: 2, url: 'bfbc58a32b5a2fbeb18282a7944f0a56d626b0b6921408f2d35f950bdeb147dd',
        hash: '57837d70babaa970d2f65bc78a88db497316cb20ff2f4724983c86d1623367a9', deleted_at: '2026-03-13 11:35:00', reason: 'expired',
        signature: 'MEUCIEN2lbCJ3uuG///Q1TWGjXbjUUjO7If5iOv5nkFpwa7IAiEA23/cDclK6YuEx/qzoQTHLXeNWug55TYnUgznz/S/nYU=' }
    assert.deepEqual(await node.verifyProof(p), { valid: true, signed: true })
    assert.deepEqual(await node.verifyProof({ ...p, reason: 'read' }), { valid: false, signed: true })
})
