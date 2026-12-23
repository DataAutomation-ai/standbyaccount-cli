/**
 * Private failure diagnostics for psql runs: SQLSTATE, statement KIND and
 * script line number only. Never message text, identifiers or row data.
 *
 * psql runs with VERBOSITY=sqlstate, so an error line is just
 * `psql:<file>:<line>: ERROR:  42501`. The kind comes from our own script
 * (clean) or from the statement keywords at that line of backup.sql
 * (restore). Kinds are built from a fixed keyword vocabulary only.
 */
import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import { dollarState } from './clean-target.mjs';

const ERROR_LINE = /^psql:(.*):(\d+): (?:ERROR|FATAL):\s+([0-9A-Z]{5})\b/;
const COMMAND_ERROR_LINE = /^(?:ERROR|FATAL):\s+([0-9A-Z]{5})\b/;
const OBJECTS = ['MATERIALIZED VIEW', 'FOREIGN TABLE', 'DEFAULT PRIVILEGES', 'EVENT TRIGGER', 'TEXT SEARCH', 'USER MAPPING',
  'TABLE', 'VIEW', 'FUNCTION', 'PROCEDURE', 'ROUTINE', 'INDEX', 'SEQUENCE', 'SCHEMA', 'TYPE', 'DOMAIN', 'EXTENSION', 'POLICY',
  'TRIGGER', 'ROLE', 'AGGREGATE', 'PUBLICATION', 'RULE', 'COLLATION', 'CAST', 'OPERATOR', 'SERVER'];
const VERBS = ['COPY', 'GRANT', 'REVOKE', 'COMMENT', 'SELECT', 'DO', 'SET', 'RESET', 'TRUNCATE', 'INSERT', 'SECURITY LABEL'];

/** Collects the first psql error (line + SQLSTATE) or a connection failure. */
export function psqlDiagnostics() {
  let first = null;
  return {
    onLine(line) {
      if (first) return;
      const match = ERROR_LINE.exec(line);
      // inClean: the error is in our own clean script (run first in the same transaction as the backup). A flag only;
      // the file name itself is never kept.
      if (match) { first = { line: Number(match[2]), sqlstate: match[3], inClean: /clean-target\.sql$/.test(match[1]) }; return; }
      // A --command (not a file) error has no `psql:<file>:<line>:` prefix.
      const command = COMMAND_ERROR_LINE.exec(line);
      if (command) first = { line: null, sqlstate: command[1], inClean: false, inCommand: true };
      else if (/^psql: error:/.test(line)) first = { connection: true };
    },
    get first() { return first; },
  };
}

/** Keyword-only kind of a statement's first line, e.g. 'ALTER TABLE', 'COPY', 'DO'. */
export function statementKind(text) {
  const head = String(text || '').trimStart().toUpperCase();
  const verb = /^(CREATE|ALTER|DROP)\s+(?:OR\s+REPLACE\s+)?(?:UNIQUE\s+|UNLOGGED\s+|TEMPORARY\s+|TRUSTED\s+|PROCEDURAL\s+)*(.*)$/s.exec(head);
  if (verb) {
    const object = OBJECTS.find(name => verb[2].startsWith(`${name} `) || verb[2].startsWith(`${name};`) || verb[2] === name);
    return object ? `${verb[1]} ${object}` : verb[1];
  }
  return VERBS.find(name => head.startsWith(`${name} `) || head.startsWith(`${name};`) || head === name) || null;
}

/** Kind of the statement that psql reports at `lineNumber` of a backup file. */
export async function statementKindAt(path, lineNumber, { open = null } = {}) {
  if (!Number.isSafeInteger(lineNumber) || lineNumber < 1) return 'OTHER';
  // open: the sealed backup's plaintext stream (encrypted on disk); otherwise a plain file.
  const input = open ? open().setEncoding('utf8') : createReadStream(path, { encoding: 'utf8' });
  const lines = createInterface({ input, crlfDelay: Infinity });
  let n = 0, kind = 'OTHER', inCopy = false, body = null;
  for await (const line of lines) {
    n++;
    if (inCopy) { if (line === '\\.') inCopy = false; }
    else if (body === null) {
      const found = statementKind(line);
      if (found) kind = found;
      if (/^COPY .* FROM stdin;$/.test(line)) inCopy = true;
      else body = dollarState(line, body);
    } else body = dollarState(line, body);
    if (n >= lineNumber) break;
  }
  lines.close();
  return kind;
}

/** The failure record: bounded code, SQLSTATE, kind, line, psql exit status. No message text or names. */
export function failureRecord(phase, diagnostic, kind, exitCode = null) {
  if (!diagnostic) return null;
  const exit = Number.isInteger(exitCode) ? exitCode : null;
  if (diagnostic.connection) return { phase, kind: 'CONNECTION', exitCode: exit };
  return { phase, sqlstate: diagnostic.sqlstate, kind: kind || 'OTHER', line: Number.isSafeInteger(diagnostic.line) ? diagnostic.line : null, exitCode: exit };
}
