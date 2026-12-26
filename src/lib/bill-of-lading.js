/**
 * Browser-safe formatter for StandbyAccount's Grand Hash Receipt & Validation Bill of Lading.
 * Strictly zero-knowledge: displays SHA-256 hashes (Source vs. Verified), counts, sizes,
 * equality verdicts, and Nitro PCR0 attestation without exposing private names or rows.
 */

const fmtBytes = b => {
  if (!Number.isSafeInteger(b) || b < 0) return '—';
  if (b < 1024) return `${b} B`;
  if (b < 1024 ** 2) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1024 ** 3) return `${(b / (1024 ** 2)).toFixed(2)} MB`;
  return `${(b / (1024 ** 3)).toFixed(2)} GB`;
};

export function formatBillOfLadingText(bol) {
  if (!bol || typeof bol !== 'object') return '';
  const verdict = bol.equal ? 'EQUAL — ALL VALIDATED LAYERS MATCH' : 'COMPLETED WITH NOTES / MISMATCH';
  const lines = [
    'STANDBYACCOUNT.COM — GRAND HASH RECEIPT & VALIDATION BILL OF LADING',
    '====================================================================',
    `Verdict:               ${verdict}`,
    `Run ID:                ${bol.jobId || 'unknown'}`,
    `Route:                 ${bol.route || 'direct'}`,
    `Issued (UTC):          ${bol.issuedAt || new Date().toISOString()}`,
    ...(bol.pcr0 ? [`AWS Nitro Enclave PCR0:${bol.pcr0}`] : []),
    '',
    'MASTER GRAND HASH COMPARISON',
    '----------------------------',
    `Source Grand Hash:     ${bol.grandHash || '—'}`,
    `Verified Grand Hash:   ${bol.verifiedGrandHash || '—'}`,
    `Hashes Equal:          ${bol.equal ? 'YES (EQUAL)' : 'NO'}`,
    `Bill of Lading SHA256: ${bol.billOfLadingSha256 || '—'}`,
    '',
    'LINE-BY-LINE VALIDATION BILL OF LADING',
    '--------------------------------------',
  ];

  for (const item of bol.items || []) {
    const statusWord = item.equal === true ? 'EQUAL' : item.equal === false ? 'MISMATCH' : String(item.status || 'SKIPPED').toUpperCase();
    const meta = [
      item.count != null ? `count=${item.count}` : null,
      item.rows != null ? `rows=${item.rows}` : null,
      item.files != null ? `files=${item.files}` : null,
      item.bytes != null ? `size=${fmtBytes(item.bytes)}` : null,
      item.durationMs != null ? `time=${(item.durationMs / 1000).toFixed(1)}s` : null,
    ].filter(Boolean).join(' · ');

    lines.push(
      `[${statusWord}] ${item.label}${meta ? ` (${meta})` : ''}`,
      `  Source SHA-256:   ${item.sourceHash || '—'}`,
      `  Verified SHA-256: ${item.verifiedHash || '—'}`,
      ...(item.note ? [`  Note:             ${item.note}`] : []),
      ''
    );
  }

  lines.push(
    'ZERO-KNOWLEDGE NOTICE',
    '---------------------',
    'This Bill of Lading was computed inside a hardware-isolated AWS Nitro Enclave.',
    'It records cryptographic SHA-256 hashes, counts, sizes, and verdicts only — never',
    'table names, row data, file paths, function source code, or encryption keys.'
  );
  return `${lines.join('\n')}\n`;
}
