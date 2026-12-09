/* Runs the very same Flowbin tools the app uses, on the server, for outside agents (Claude Code, scripts, any MCP client).
   It builds a workspace from the saved items, lets the tool change it, and reports exactly which items changed. */
import './shared/store.js';
import './shared/entities.js';
import './shared/tools.js';
import './shared/workflows.js';

const F = globalThis.Flowbin;
let chain = Promise.resolve();   // the shared logic keeps one workspace in memory, so runs go one at a time

export const TOOL_DEFS = F.tools.defs.filter((d) => d.name !== 'run_workflow');
export const READ_ONLY = new Set(['get_overview', 'search', 'list_pages', 'read_page', 'query_database', 'list_tasks', 'read_file', 'list_files', 'list_workflows', 'list_comments']);

// entities: [{ key, kind, data (JSON string), version }]; returns { result, changes: [{ key, kind, data|null, base }] }
export function runTool(entities, name, input, actor) {
  const run = chain.then(async () => {
    if (name === 'run_workflow') return { result: { error: 'Workflows run in the browser. Ask a person to run it, or use the other tools.' }, changes: [] };
    const before = new Map(); for (const e of entities) before.set(e.key, { version: e.version, json: e.data });
    const ws = F.entities.implode(entities.map((e) => ({ key: e.key, kind: e.kind, data: e.data })));
    F.attach(ws); F.actor = actor || null; F.flush = F.flush || (() => {});
    let result; try { result = await F.tools.run(name, input || {}); } finally { F.actor = null; }
    const after = F.entities.explode(F.ws()); const changes = [];
    for (const [key, v] of after) { const b = before.get(key); if (!b) changes.push({ key, kind: v.kind, data: JSON.parse(v.json), base: 0 }); else if (b.json !== v.json) changes.push({ key, kind: v.kind, data: JSON.parse(v.json), base: b.version }); }
    for (const [key, b] of before) if (!after.has(key)) changes.push({ key, kind: key[0], data: null, base: b.version });
    return { result, changes };
  });
  chain = run.catch(() => {});
  return run;
}
export const stable = (o) => F.entities.stable(o);
