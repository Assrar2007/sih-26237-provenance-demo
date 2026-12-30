export type Screen = 'overview' | 'distributions' | 'recipient' | 'verify' | 'ledger' | 'keys' | 'lab';

export const routes: { id: Screen; label: string; glyph: string; group: 'Monitor' | 'Workflow' | 'Evidence' | 'Trust'; summary: string }[] = [
  { id: 'overview', label: 'Overview', glyph: '◎', group: 'Monitor', summary: 'System status, guided workflow, and items needing attention.' },
  { id: 'distributions', label: 'Distributions', glyph: '↗', group: 'Workflow', summary: 'Encrypt once, envelope per recipient; inspect, import, and export packages.' },
  { id: 'recipient', label: 'Recipient desk', glyph: '⇣', group: 'Workflow', summary: 'Open a package with a local key, mark the copy, and sign a receipt.' },
  { id: 'verify', label: 'Forensic verification', glyph: '⌕', group: 'Evidence', summary: 'Extract the PDF marker and check it against signed ledger events.' },
  { id: 'ledger', label: 'Event ledger', glyph: '▤', group: 'Evidence', summary: 'Search signed decryption receipts and validate the local hash chain.' },
  { id: 'keys', label: 'Key registry', glyph: '◇', group: 'Trust', summary: 'Enroll demo identities, review fingerprints, and manage revocation.' },
  { id: 'lab', label: 'Watermark lab', glyph: '⌗', group: 'Trust', summary: 'See exactly what the marker embeds and how it behaves under change.' },
];

export function screenFromHash(hash: string): Screen {
  const id = hash.replace(/^#\/?/, '');
  return routes.some((route) => route.id === id) ? (id as Screen) : 'overview';
}
