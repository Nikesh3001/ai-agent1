const MAX_ZIP_ENTRIES = 1500;
const MAX_SINGLE_ENTRY_BYTES = 2_000_000;
const MAX_TOTAL_DECOMPRESSED_BYTES = 6_000_000;
const MAX_EXTRACTED_CHARS = 80_000;

export type OfficeDocKind = 'docx' | 'xlsx' | 'pptx';

interface ZipEntryMeta {
  name: string;
  compressionMethod: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
}

export function detectClientOfficeKind(mimeType: string, filename?: string): OfficeDocKind | null {
  const m = (mimeType || '').split(';')[0].trim().toLowerCase();
  if (m === 'application/vnd.openxmlformats-officedocument.wordprocessingml.document') return 'docx';
  if (m === 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet') return 'xlsx';
  if (m === 'application/vnd.openxmlformats-officedocument.presentationml.presentation') return 'pptx';
  const ext = ((filename || '').split('.').pop() || '').toLowerCase();
  if (ext === 'docx' || ext === 'xlsx' || ext === 'pptx') return ext;
  return null;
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

function parseDocxXml(xml: string): string {
  const withBreaks = xml
    .replace(/<w:tab\b[^>]*\/?>/gi, '\t')
    .replace(/<w:(?:br|cr)\b[^>]*\/?>/gi, '\n')
    .replace(/<\/w:tc>/gi, '\t')
    .replace(/<\/w:(?:p|tr)>/gi, '\n');

  const chunks: string[] = [];
  const re = /<w:t(?:\s+[^>]*)?>([\s\S]*?)<\/w:t>|(\n|\t)/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(withBreaks)) !== null) {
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

function parsePptxSlideXml(xml: string): string {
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

function parseXlsxSheetXml(xml: string, sharedStrings: string[]): string {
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

async function inflateRawBounded(bytes: Uint8Array, maxBytes: number): Promise<Uint8Array | null> {
  if (typeof DecompressionStream === 'undefined') return null;
  const ds = new DecompressionStream('deflate-raw');
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  // Feed compressed slice concurrently so large streams never deadlock
  const writePromise = writer.write(new Uint8Array(bytes)).then(() => writer.close()).catch(() => {});
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        await writer.abort().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
    await writePromise;
  } catch {
    return null;
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

async function readZipEntryText(
  file: Blob,
  entry: ZipEntryMeta,
  budget: { remaining: number },
  decoder: TextDecoder
): Promise<string> {
  if (entry.uncompressedSize > MAX_SINGLE_ENTRY_BYTES || budget.remaining <= 0) {
    return '';
  }
  // Read only the 30-byte local header to learn exact data offset (skips embedded media completely)
  const lfhBuf = new DataView(await file.slice(entry.localHeaderOffset, entry.localHeaderOffset + 30).arrayBuffer());
  if (lfhBuf.byteLength < 30 || lfhBuf.getUint32(0, true) !== 0x04034b50) {
    return '';
  }
  const nameLen = lfhBuf.getUint16(26, true);
  const extraLen = lfhBuf.getUint16(28, true);
  const dataStart = entry.localHeaderOffset + 30 + nameLen + extraLen;
  const dataEnd = dataStart + entry.compressedSize;
  if (dataEnd > file.size || dataEnd < dataStart) return '';

  const compressed = new Uint8Array(await file.slice(dataStart, dataEnd).arrayBuffer());
  const maxOut = Math.min(MAX_SINGLE_ENTRY_BYTES, budget.remaining);

  let rawBytes: Uint8Array | null = null;
  if (entry.compressionMethod === 0) {
    if (compressed.byteLength > maxOut) return '';
    rawBytes = compressed;
  } else if (entry.compressionMethod === 8) {
    rawBytes = await inflateRawBounded(compressed, maxOut);
  }
  if (!rawBytes) return '';

  budget.remaining -= rawBytes.byteLength;
  return decoder.decode(rawBytes);
}

/**
 * Extracts readable text from .docx, .xlsx, or .pptx files directly in the browser using
 * Blob.slice() + native DecompressionStream('deflate-raw'). Never loads embedded images/videos
 * into memory and completes in tens of milliseconds even for 40–50 MB lecture decks.
 *
 * Returns null if the browser lacks DecompressionStream or the file uses unsupported ZIP features
 * (caller can then fall back to /api/extract-document).
 */
export async function extractOfficeTextLocally(
  file: Blob,
  kind: OfficeDocKind
): Promise<{ text: string; sectionCount: number } | null> {
  if (typeof DecompressionStream === 'undefined') return null;
  if (file.size < 22) return null;

  // Verify PK header on the first 4 bytes only
  const magic = new Uint8Array(await file.slice(0, 4).arrayBuffer());
  if (magic[0] !== 0x50 || magic[1] !== 0x4b) {
    throw new Error('File is not a valid Office document (.docx, .xlsx, or .pptx).');
  }

  // Read only the final 64 KB to locate End of Central Directory (EOCD)
  const tailSize = Math.min(file.size, 65_557);
  const tailStart = file.size - tailSize;
  const tailBuf = await file.slice(tailStart, file.size).arrayBuffer();
  const tailView = new DataView(tailBuf);

  let eocdLocal = -1;
  for (let i = tailBuf.byteLength - 22; i >= 0; i--) {
    if (tailView.getUint32(i, true) === 0x06054b50) {
      eocdLocal = i;
      break;
    }
  }
  if (eocdLocal === -1) return null;

  const entryCount = tailView.getUint16(eocdLocal + 10, true);
  const cdSize = tailView.getUint32(eocdLocal + 12, true);
  const cdOffset = tailView.getUint32(eocdLocal + 16, true);
  // Defer ZIP64 archives to the server-side extractor
  if (entryCount === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) return null;
  if (cdOffset + cdSize > file.size || cdSize > 4_000_000) return null;

  const cdBuf = await file.slice(cdOffset, cdOffset + cdSize).arrayBuffer();
  const cdView = new DataView(cdBuf);
  const cdBytes = new Uint8Array(cdBuf);
  const decoder = new TextDecoder('utf-8');

  const entries: ZipEntryMeta[] = [];
  const boundedCount = Math.min(entryCount, MAX_ZIP_ENTRIES);
  let pos = 0;

  for (let i = 0; i < boundedCount && pos + 46 <= cdBuf.byteLength; i++) {
    if (cdView.getUint32(pos, true) !== 0x02014b50) break;
    const compressionMethod = cdView.getUint16(pos + 10, true);
    const compressedSize = cdView.getUint32(pos + 20, true);
    const uncompressedSize = cdView.getUint32(pos + 24, true);
    const nameLen = cdView.getUint16(pos + 28, true);
    const extraLen = cdView.getUint16(pos + 30, true);
    const commentLen = cdView.getUint16(pos + 32, true);
    const localHeaderOffset = cdView.getUint32(pos + 42, true);
    if (
      compressedSize === 0xffffffff ||
      uncompressedSize === 0xffffffff ||
      localHeaderOffset === 0xffffffff
    ) {
      return null;
    }

    const nameStart = pos + 46;
    const nameEnd = nameStart + nameLen;
    if (nameEnd > cdBuf.byteLength) break;

    entries.push({
      name: decoder.decode(cdBytes.subarray(nameStart, nameEnd)),
      compressionMethod,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
    });
    pos = nameEnd + extraLen + commentLen;
  }

  const byName = new Map(entries.map((e) => [e.name, e]));
  const budget = { remaining: MAX_TOTAL_DECOMPRESSED_BYTES };
  const parts: string[] = [];
  let sectionCount = 0;

  if (kind === 'docx') {
    const docEntry = byName.get('word/document.xml');
    if (!docEntry) return null;
    const bodyText = parseDocxXml(await readZipEntryText(file, docEntry, budget, decoder));
    if (bodyText) {
      parts.push(bodyText);
      sectionCount += 1;
    }
    const extraEntries = entries
      .filter((e) => /^word\/(?:header|footer|footnotes)\d*\.xml$/i.test(e.name))
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const extra of extraEntries) {
      const text = parseDocxXml(await readZipEntryText(file, extra, budget, decoder));
      if (text) {
        parts.push(text);
        sectionCount += 1;
      }
      if (parts.join('\n\n').length >= MAX_EXTRACTED_CHARS) break;
    }
  } else if (kind === 'xlsx') {
    const sharedEntry = byName.get('xl/sharedStrings.xml');
    const sharedStrings = sharedEntry
      ? parseXlsxSharedStrings(await readZipEntryText(file, sharedEntry, budget, decoder))
      : [];
    const sheetEntries = entries
      .filter((e) => /^xl\/worksheets\/sheet\d+\.xml$/i.test(e.name))
      .sort((a, b) => numericPartOrder(a.name) - numericPartOrder(b.name));
    if (sheetEntries.length === 0) return null;
    for (const sheet of sheetEntries.slice(0, 12)) {
      const tableText = parseXlsxSheetXml(
        await readZipEntryText(file, sheet, budget, decoder),
        sharedStrings
      );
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
    if (slideEntries.length === 0) return null;
    for (const slide of slideEntries.slice(0, 150)) {
      const slideText = parsePptxSlideXml(await readZipEntryText(file, slide, budget, decoder));
      if (slideText) {
        sectionCount += 1;
        parts.push(`--- Slide ${numericPartOrder(slide.name) || sectionCount} ---\n${slideText}`);
      }
      if (parts.join('\n\n').length >= MAX_EXTRACTED_CHARS) break;
    }
  }

  const joined = parts.join('\n\n').trim();
  const text =
    joined.length > MAX_EXTRACTED_CHARS
      ? `${joined.slice(0, MAX_EXTRACTED_CHARS)}\n[...document truncated...]`
      : joined;
  return { text, sectionCount };
}
