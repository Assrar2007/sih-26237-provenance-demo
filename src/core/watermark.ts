import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';
import { randomId, sha256Hex } from './encoding';

const MAX_PDF_BYTES = 20 * 1024 * 1024;
const TOKEN_PREFIX = 'SIH26237-';

export async function createSamplePdf(): Promise<Uint8Array> {
  const pdf = await PDFDocument.create();
  const page = pdf.addPage([612, 792]);
  const font = await pdf.embedFont(StandardFonts.Helvetica);
  page.drawText('SENTINEL // SYNTHETIC TEST DOCUMENT', {
    x: 64,
    y: 690,
    size: 16,
    font,
    color: rgb(0.08, 0.16, 0.22),
  });
  page.drawText('Generated locally for the SIH 26237 demonstration.', {
    x: 64,
    y: 654,
    size: 11,
    font,
    color: rgb(0.28, 0.34, 0.38),
  });
  page.drawText('No operational or sensitive information is present.', {
    x: 64,
    y: 634,
    size: 11,
    font,
    color: rgb(0.28, 0.34, 0.38),
  });
  return pdf.save();
}

export async function applySessionWatermark(pdfBytes: Uint8Array): Promise<{ bytes: Uint8Array; token: string; commitment: string }> {
  if (pdfBytes.length === 0 || pdfBytes.length > MAX_PDF_BYTES) throw new Error('PDF must be between 1 byte and 20 MiB.');
  const token = `${TOKEN_PREFIX}${randomId(16).toUpperCase()}`;
  const pdf = await PDFDocument.load(pdfBytes, { updateMetadata: false });
  if (pdf.getPageCount() === 0) throw new Error('The selected PDF has no pages.');
  const font = await pdf.embedFont(StandardFonts.Helvetica);
  for (const page of pdf.getPages()) {
    const { width } = page.getSize();
    page.drawText(`FORENSIC SESSION MARKER  ${token}`, {
      x: 32,
      y: 18,
      size: 7,
      font,
      color: rgb(0.28, 0.34, 0.38),
      opacity: 0.8,
      maxWidth: Math.max(120, width - 64),
    });
  }
  pdf.setKeywords([token]);
  const bytes = await pdf.save();
  return { bytes, token, commitment: await sha256Hex(new TextEncoder().encode(token)) };
}

export async function extractSessionWatermark(pdfBytes: Uint8Array): Promise<string | null> {
  if (pdfBytes.length === 0 || pdfBytes.length > MAX_PDF_BYTES) throw new Error('PDF must be between 1 byte and 20 MiB.');
  const pdf = await PDFDocument.load(pdfBytes, { updateMetadata: false });
  const matches = (pdf.getKeywords() ?? '').match(/SIH26237-[A-F0-9]{32}/g) ?? [];
  const distinct = [...new Set(matches)];
  if (distinct.length > 1) throw new Error('PDF contains ambiguous multiple session markers.');
  return distinct[0] ?? null;
}

export function isPdfFile(file: File): boolean {
  return file.name.toLowerCase().endsWith('.pdf') && (file.type === 'application/pdf' || file.type === '');
}
