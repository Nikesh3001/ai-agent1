import zlib from 'node:zlib';

const MAX_ZIP_ENTRIES = 1500;
const MAX_SINGLE_ENTRY_BYTES = 2_000_000;
const MAX_TOTAL_DECOMPRESSED_BYTES = 6_000_000;
const MAX_EXTRACTED_CHARS = 80_000;

export interface ExtractedOfficeDocument {
  kind: 'docx' | 'xlsx' | 'pptx';
  text: string;
  sectionCount: number;
  truncated: boolean;
}

interface ZipEntryRecord {
  name: string;
  compressionMethod: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
}

function decodeXmlEntities(raw: string): string {
  return raw
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
    })
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function findEndOfCentralDirectory(buf: Buffer): number {
  const minOffset = Math.max(0, buf.length - 65_557);
  for (let i = buf.length - 22; i >= minOffset; i--) {
    if (
      buf[i] === 0x50 &&
      buf[i + 1] === 0x4b &&
      buf[i + 2] === 0x05 &&
      buf[i + 3] === 0x06
    ) {
      return i;
    }
  }
  return -1;
}

function parseZipEntries(buf: Buffer): ZipEntryRecord[] {
  if (buf.length < 22 || buf[0] !== 0x50 || buf[1] !== 0x4b) {
    throw new Error('File is not a valid Office ZIP document.');
  }

  const eocdOffset = findEndOfCentralDirectory(buf);
  if (eocdOffset === -1) {
    throw new Error('Invalid Office archive: missing central directory.');
  }

  const entryCount = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  if (cdOffset >= buf.length) {
    throw new Error('Invalid Office archive: central directory offset out of bounds.');
  }

  const boundedCount = Math.min(entryCount, MAX_ZIP_ENTRIES);
  const entries: ZipEntryRecord[] = [];
  let pos = cdOffset;

  for (let i = 0; i < boundedCount && pos + 46 <= buf.length; i++) {
    if (
      buf[pos] !== 0x50 ||
      buf[pos + 1] !== 0x4b ||
      buf[pos + 2] !== 0x01 ||
      buf[pos + 3] !== 0x02
    ) {
      break;
    }
    const compressionMethod = buf.readUInt16LE(pos + 10);
    const compressedSize = buf.readUInt32LE(pos + 20);
    const uncompressedSize = buf.readUInt32LE(pos + 24);
    const fileNameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localHeaderOffset = buf.readUInt32LE(pos + 42);

    const nameStart = pos + 46;
    const nameEnd = nameStart + fileNameLen;
    if (nameEnd > buf.length) break;

    const name = buf.subarray(nameStart, nameEnd).toString('utf8');
    entries.push({
      name,
      compressionMethod,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
    });

    pos = nameEnd + extraLen + commentLen;
  }

  return entries;
}

function readZipEntryBuffer(
  buf: Buffer,
  entry: ZipEntryRecord,
  budget: { remaining: number }
): Buffer | null {
  if (entry.uncompressedSize > MAX_SINGLE_ENTRY_BYTES || budget.remaining <= 0) {
    return null;
  }
  const off = entry.localHeaderOffset;
  if (off + 30 > buf.length) return null;
  if (
    buf[off] !== 0x50 ||
    buf[off + 1] !== 0x4b ||
    buf[off + 2] !== 0x03 ||
    buf[off + 3] !== 0x04
  ) {
    return null;
  }
  const fileNameLen = buf.readUInt16LE(off + 26);
  const extraLen = buf.readUInt16LE(off + 28);
  const dataStart = off + 30 + fileNameLen + extraLen;
  const dataEnd = dataStart + entry.compressedSize;
  if (dataStart > buf.length || dataEnd > buf.length || dataEnd < dataStart) {
    return null;
  }

  const slice = buf.subarray(dataStart, dataEnd);
  const maxOut = Math.min(MAX_SINGLE_ENTRY_BYTES, budget.remaining);
  let out: Buffer;

  if (entry.compressionMethod === 0) {
    if (slice.length > maxOut) return null;
    out = slice;
  } else if (entry.compressionMethod === 8) {
    try {
      out = zlib.inflateRawSync(slice, { maxOutputLength: maxOut });
    } catch {
      return null;
    }
  } else {
    return null;
  }

  budget.remaining -= out.length;
  return out;
}

function parseDocxXmlToText(xml: string): string {
  const withBreaks = xml
    .replace(/<w:tab\b[^>]*\/?>/gi, '\t')
    .replace(/<w:(?:br|cr)\b[^>]*\/?>/gi, '\n')
    .replace(/<\/w:tc>/gi, '\t')
    .replace(/<\/w:(?:p|tr)>/gi, '\n');

  const chunks: string[] = [];
  const textTagRe = /<w:t(?:\s+[^>]*)?>([\s\S]*?)<\/w:t>|(\n|\t)/gi;
  let match: RegExpExecArray | null;
  while ((match = textTagRe.exec(withBreaks)) !== null) {
    if (match[1] !== undefined) chunks.push(decodeXmlEntities(match[1]));
    else if (match[2]) chunks.push(match[2]);
  }
  return chunks
    .join('')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\t+/g, ' | ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function parsePptxSlideXmlToText(xml: string): string {
  const withBreaks = xml
    .replace(/<a:br\b[^>]*\/?>/gi, '\n')
    .replace(/<\/a:p>/gi, '\n');
  const parts: string[] = [];
  const re = /<a:t(?:\s+[^>]*)?>([\s\S]*?)<\/a:t>|(\n)/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(withBreaks)) !== null) {
    if (match[1] !== undefined) parts.push(decodeXmlEntities(match[1]));
    else if (match[2]) parts.push('\n');
  }
  return parts
    .join('')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function parseXlsxSharedStrings(xml: string): string[] {
  const strings: string[] = [];
  const siRe = /<si\b[^>]*>([\s\S]*?)<\/si>/gi;
  let siMatch: RegExpExecArray | null;
  while ((siMatch = siRe.exec(xml)) !== null) {
    const inner = siMatch[1];
    const tParts: string[] = [];
    const tRe = /<t(?:\s+[^>]*)?>([\s\S]*?)<\/t>/gi;
    let tMatch: RegExpExecArray | null;
    while ((tMatch = tRe.exec(inner)) !== null) {
      tParts.push(decodeXmlEntities(tMatch[1]));
    }
    strings.push(tParts.join(''));
  }
  return strings;
}

function parseXlsxSheetToText(xml: string, sharedStrings: string[]): string {
  const rows: string[] = [];
  const rowRe = /<row\b[^>]*>([\s\S]*?)<\/row>/gi;
  let rowMatch: RegExpExecArray | null;
  while ((rowMatch = rowRe.exec(xml)) !== null && rows.length < 500) {
    const cells: string[] = [];
    const cellRe = /<c\b([^>]*)>([\s\S]*?)<\/c>/gi;
    let cellMatch: RegExpExecArray | null;
    while ((cellMatch = cellRe.exec(rowMatch[1])) !== null && cells.length < 40) {
      const attrs = cellMatch[1];
      const inner = cellMatch[2];
      const typeMatch = /\bt="([^"]+)"/i.exec(attrs);
      const cellType = typeMatch ? typeMatch[1] : '';

      let val = '';
      if (cellType === 'inlineStr') {
        const tMatch = /<t(?:\s+[^>]*)?>([\s\S]*?)<\/t>/i.exec(inner);
        val = tMatch ? decodeXmlEntities(tMatch[1]) : '';
      } else {
        const vMatch = /<v\b[^>]*>([\s\S]*?)<\/v>/i.exec(inner);
        const rawVal = vMatch ? decodeXmlEntities(vMatch[1]).trim() : '';
        if (cellType === 's') {
          const idx = Number.parseInt(rawVal, 10);
          val = Number.isFinite(idx) && sharedStrings[idx] !== undefined ? sharedStrings[idx] : '';
        } else if (cellType === 'b') {
          val = rawVal === '1' ? 'TRUE' : 'FALSE';
        } else {
          val = rawVal;
        }
      }
      cells.push(val.replace(/\s+/g, ' ').trim());
    }
    if (cells.some(Boolean)) {
      rows.push(cells.join(' | '));
    }
  }
  return rows.join('\n').trim();
}

function numericPartOrder(name: string): number {
  const m = /(\d+)\.xml$/i.exec(name);
  return m ? Number.parseInt(m[1], 10) : 0;
}

export function detectOfficeKind(mimeType: string, filename?: string): 'docx' | 'xlsx' | 'pptx' | null {
  const m = (mimeType || '').split(';')[0].trim().toLowerCase();
  if (m === 'application/vnd.openxmlformats-officedocument.wordprocessingml.document') return 'docx';
  if (m === 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet') return 'xlsx';
  if (m === 'application/vnd.openxmlformats-officedocument.presentationml.presentation') return 'pptx';
  const ext = ((filename || '').split('.').pop() || '').toLowerCase();
  if (ext === 'docx' || ext === 'xlsx' || ext === 'pptx') return ext;
  return null;
}

/**
 * Safely extracts readable text from OOXML (.docx, .xlsx, .pptx) documents using Node's
 * built-in zlib with strict entry count and decompression size caps.
 */
export function extractTextFromOfficeBuffer(
  buf: Buffer,
  kind: 'docx' | 'xlsx' | 'pptx'
): ExtractedOfficeDocument {
  const entries = parseZipEntries(buf);
  const byName = new Map(entries.map((e) => [e.name, e]));
  const budget = { remaining: MAX_TOTAL_DECOMPRESSED_BYTES };

  const parts: string[] = [];
  let sectionCount = 0;

  if (kind === 'docx') {
    const docEntry = byName.get('word/document.xml');
    if (!docEntry) {
      throw new Error('Could not find document body inside the .docx file.');
    }
    const docXml = readZipEntryBuffer(buf, docEntry, budget)?.toString('utf8') || '';
    const bodyText = parseDocxXmlToText(docXml);
    if (bodyText) {
      parts.push(bodyText);
      sectionCount += 1;
    }
    const extraEntries = entries
      .filter((e) => /^word\/(?:header|footer|footnotes)\d*\.xml$/i.test(e.name))
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const extra of extraEntries) {
      const xml = readZipEntryBuffer(buf, extra, budget)?.toString('utf8') || '';
      const text = parseDocxXmlToText(xml);
      if (text) {
        parts.push(text);
        sectionCount += 1;
      }
      if (parts.join('\n\n').length >= MAX_EXTRACTED_CHARS) break;
    }
  } else if (kind === 'xlsx') {
    const sharedEntry = byName.get('xl/sharedStrings.xml');
    const sharedStrings = sharedEntry
      ? parseXlsxSharedStrings(readZipEntryBuffer(buf, sharedEntry, budget)?.toString('utf8') || '')
      : [];
    const sheetEntries = entries
      .filter((e) => /^xl\/worksheets\/sheet\d+\.xml$/i.test(e.name))
      .sort((a, b) => numericPartOrder(a.name) - numericPartOrder(b.name));
    if (sheetEntries.length === 0) {
      throw new Error('Could not find worksheet data inside the .xlsx file.');
    }
    for (const sheet of sheetEntries.slice(0, 12)) {
      const xml = readZipEntryBuffer(buf, sheet, budget)?.toString('utf8') || '';
      const tableText = parseXlsxSheetToText(xml, sharedStrings);
      if (tableText) {
        sectionCount += 1;
        parts.push(`--- Sheet ${numericPartOrder(sheet.name) || sectionCount} ---\n${tableText}`);
      }
      if (parts.join('\n\n').length >= MAX_EXTRACTED_CHARS) break;
    }
  } else if (kind === 'pptx') {
    const slideEntries = entries
      .filter((e) => /^ppt\/slides\/slide\d+\.xml$/i.test(e.name))
      .sort((a, b) => numericPartOrder(a.name) - numericPartOrder(b.name));
    if (slideEntries.length === 0) {
      throw new Error('Could not find slide content inside the .pptx file.');
    }
    for (const slide of slideEntries.slice(0, 150)) {
      const xml = readZipEntryBuffer(buf, slide, budget)?.toString('utf8') || '';
      const slideText = parsePptxSlideXmlToText(xml);
      if (slideText) {
        sectionCount += 1;
        parts.push(`--- Slide ${numericPartOrder(slide.name) || sectionCount} ---\n${slideText}`);
      }
      if (parts.join('\n\n').length >= MAX_EXTRACTED_CHARS) break;
    }
  }

  const joined = parts.join('\n\n').trim();
  const truncated = joined.length > MAX_EXTRACTED_CHARS;
  return {
    kind,
    text: truncated ? `${joined.slice(0, MAX_EXTRACTED_CHARS)}\n[...document truncated...]` : joined,
    sectionCount,
    truncated,
  };
}
