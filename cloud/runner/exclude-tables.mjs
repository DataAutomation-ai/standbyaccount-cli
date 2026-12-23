/**
 * Whole-table exclusion for the fan-out copy.
 *
 * pg_dump --exclude-table already drops an excluded table's own DDL, data,
 * indexes, constraints, triggers, policies, grants and comments. What it
 * does NOT drop are other objects that reference the table: views,
 * materialized views, foreign keys from kept tables, policies on kept tables,
 * functions whose signature uses its row type, and so on. Those would fail
 * the restore. This prunes them from the raw schema dump.
 *
 * It works on pg_dump's own object blocks ("-- Name: …; Type: …; Schema: …")
 * and on its fully qualified, quoted references. Both are guaranteed by
 * search_path='' and --quote-all-identifiers. Function bodies (dollar-quoted)
 * are not searched: they are not validated at restore time.
 *
 * Pruning cascades: a dropped view or function becomes a reference that other
 * blocks are pruned for. A kept TABLE that references an excluded object
 * (inheritance, a column of its row type) is refused instead of silently
 * dropping data the operator did not exclude.
 */
import { validateExcludeTableData } from '../../utility/portabase-core.mjs';

const fail = code => { throw Object.assign(new Error(code), { code }); };
const HEADER = /^--\n-- Name: ([^;\n]*); Type: ([^;\n]*); Schema: ([^;\n]*);[^\n]*\n--\n/gm;
const RELATION_TYPES = new Set(['VIEW', 'MATERIALIZED VIEW', 'SEQUENCE', 'FOREIGN TABLE']);
const ROUTINE_TYPES = new Set(['FUNCTION', 'PROCEDURE', 'AGGREGATE']);
const TYPE_TYPES = new Set(['TYPE', 'DOMAIN']);
const KEPT_TYPES = new Set(['TABLE']);

const quoteIdent = name => `"${name.replaceAll('"', '""')}"`;

/** `schema.table` entries (validated) → [schema, table] pairs. */
export function parseExcludeTables(value) {
  let entries;
  try { entries = validateExcludeTableData(value); } catch { fail('invalid_exclude_tables'); }
  return entries.map(entry => entry.split('.'));
}

/** pg_dump pattern that matches exactly this table, case and `$` included. */
export function excludeTableArgs(pairs) {
  return pairs.flatMap(([schema, table]) => ['--exclude-table', `${quoteIdent(schema)}.${quoteIdent(table)}`]);
}

/** pg_dump pattern that preserves the table's schema/DDL/FKs while omitting its rows. */
export function excludeTableDataArgs(pairs) {
  return pairs.flatMap(([schema, table]) => ['--exclude-table-data', `${quoteIdent(schema)}.${quoteIdent(table)}`]);
}

export function splitBlocks(sql) {
  const blocks = [];
  let last = 0, header = null;
  for (const match of sql.matchAll(HEADER)) {
    blocks.push({ ...(header || { type: null }), text: sql.slice(last, match.index) });
    header = { name: match[1], type: match[2], schema: match[3] };
    last = match.index;
  }
  blocks.push({ ...(header || { type: null }), text: sql.slice(last) });
  return blocks.filter((block, i) => i > 0 || block.text);
}

const withoutBodies = text => text.replace(/\$([A-Za-z_][A-Za-z0-9_]*)?\$[\s\S]*?\$\1\$/g, '$$$$');

/**
 * Remove every block that references an excluded table, directly or via an
 * object already removed. Returns the pruned SQL, plus the relations that
 * dropped with it (so the data dump and verification can skip them too).
 */
export function pruneExcludedSchema(sql, pairs) {
  const refs = new Set(pairs.map(([s, t]) => `${quoteIdent(s)}.${quoteIdent(t)}`));
  const excludedSelf = new Set(pairs.map(([s, t]) => `${s}.${t}`));
  const dropped = new Set(), droppedRelations = [];
  const blocks = splitBlocks(sql);
  for (let changed = true; changed;) {
    changed = false;
    const patterns = [...refs];
    blocks.forEach((block, i) => {
      if (dropped.has(i) || !block.type) return;
      const text = withoutBodies(block.text);
      if (!patterns.some(ref => text.includes(ref))) return;
      // The excluded table's own block (if pg_dump emitted it) simply goes.
      const self = KEPT_TYPES.has(block.type) && excludedSelf.has(`${block.schema}.${block.name}`);
      if (KEPT_TYPES.has(block.type) && !self) fail('excluded_table_required_by_kept_table');
      dropped.add(i); changed = true;
      const schema = block.schema;
      if (schema === '-') return;
      const base = block.name.split('(')[0];
      if (self) return;
      if (RELATION_TYPES.has(block.type)) {
        refs.add(`${quoteIdent(schema)}.${quoteIdent(base)}`);
        droppedRelations.push([schema, base]);
      } else if (ROUTINE_TYPES.has(block.type)) refs.add(`${quoteIdent(schema)}.${quoteIdent(base)}(`);
      else if (TYPE_TYPES.has(block.type)) refs.add(`${quoteIdent(schema)}.${quoteIdent(base)}`);
    });
  }
  return {
    sql: blocks.filter((_, i) => !dropped.has(i)).map(block => block.text).join(''),
    droppedObjects: dropped.size,
    droppedRelations,
  };
}
