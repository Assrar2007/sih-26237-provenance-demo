import { PDFDocument } from 'pdf-lib';
import { sha256Hex } from './encoding';
import { extractSessionWatermark } from './watermark';

export type LabCaseId = 'present' | 'metadata-stripped' | 'invalid-pdf' | 'ambiguous' | 'resaved';
export type LabOutcome = 'extracted' | 'missing' | 'error' | 'ambiguous';

export type LabCaseResult = {
  id: LabCaseId;
  title: string;
  transformation: string;
  outcome: LabOutcome;
  extractedToken: string | null;
  matchesOriginal: boolean;
  /** Whether this transformation left page content (incl. the visible footer) untouched. Not machine-checked. */
  footerUntouched: boolean;
  detail: string;
};

export const LAB_CASES: { id: LabCaseId; title: string; transformation: string }[] = [
  { id: 'present', title: 'Marker present', transformation: 'Marked PDF as produced by the recipient desk.' },
  { id: 'resaved', title: 'Re-saved document', transformation: 'Reopened and saved again with pdf-lib (the only re-save tool tested).' },
  { id: 'metadata-stripped', title: 'Metadata stripped', transformation: 'PDF Keywords field cleared; visible footer left on the page.' },
  { id: 'ambiguous', title: 'Ambiguous marker', transformation: 'A second, different SIH26237 token added to Keywords.' },
  { id: 'invalid-pdf', title: 'Invalid PDF', transformation: 'File body replaced by non-PDF bytes.' },
];

export async function runLabCase(id: LabCaseId, markedPdf: Uint8Array, originalToken: string): Promise<LabCaseResult> {
  const meta = LAB_CASES.find((item) => item.id === id)!;
  let bytes: Uint8Array;
  const footer = id !== 'invalid-pdf';
  switch (id) {
    case 'present':
      bytes = markedPdf;
      break;
    case 'resaved':
      bytes = await (await PDFDocument.load(markedPdf, { updateMetadata: false })).save();
      break;
    case 'metadata-stripped': {
      const pdf = await PDFDocument.load(markedPdf, { updateMetadata: false });
      pdf.setKeywords([]);
      bytes = await pdf.save();
      break;
    }
    case 'ambiguous': {
      const pdf = await PDFDocument.load(markedPdf, { updateMetadata: false });
      const decoy = `SIH26237-${(await sha256Hex(new TextEncoder().encode(originalToken))).slice(0, 32).toUpperCase()}`;
      pdf.setKeywords([originalToken, decoy]);
      bytes = await pdf.save();
      break;
    }
    case 'invalid-pdf':
      bytes = new TextEncoder().encode('This is not a PDF document.');
      break;
  }
  try {
    const token = await extractSessionWatermark(bytes);
    return {
      ...meta,
      outcome: token ? 'extracted' : 'missing',
      extractedToken: token,
      matchesOriginal: token === originalToken,
      footerUntouched: footer,
      detail: token
        ? token === originalToken ? 'Metadata token extracted and equals the original session token.' : 'A token was extracted but it differs from the original.'
        : 'No metadata token found. The visible footer is not machine-checked, so the verifier reports no marker.',
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return {
      ...meta,
      outcome: message.includes('ambiguous') ? 'ambiguous' : 'error',
      extractedToken: null,
      matchesOriginal: false,
      footerUntouched: footer,
      detail: message.includes('ambiguous') ? 'Extraction refused: multiple distinct markers. No attribution is made.' : `Extraction failed: ${message}`,
    };
  }
}

export async function runAllLabCases(markedPdf: Uint8Array, originalToken: string): Promise<LabCaseResult[]> {
  const results: LabCaseResult[] = [];
  for (const item of LAB_CASES) results.push(await runLabCase(item.id, markedPdf, originalToken));
  return results;
}

/** Describes exactly what applySessionWatermark embeds, read back from the bytes. */
export async function describeEmbedding(markedPdf: Uint8Array): Promise<{ pages: number; keywords: string; producer: string | null; footerTemplate: string }> {
  const pdf = await PDFDocument.load(markedPdf, { updateMetadata: false });
  return {
    pages: pdf.getPageCount(),
    keywords: pdf.getKeywords() ?? '',
    producer: pdf.getProducer() ?? null,
    footerTemplate: 'FORENSIC SESSION MARKER  <token>  (7 pt Helvetica, 80% opacity, bottom-left of every page)',
  };
}
