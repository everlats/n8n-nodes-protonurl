// Copie les icônes et le fichier codex (.node.json) à côté du code compilé.
import { cpSync, readdirSync } from 'node:fs'
for (const dir of ['credentials', 'nodes/ProtonUrl']) {
    for (const f of readdirSync(dir)) {
        if (f.endsWith('.svg') || f.endsWith('.json')) cpSync(`${dir}/${f}`, `dist/${dir}/${f}`)
    }
}
