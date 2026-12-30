import assert from 'node:assert/strict';
import test from 'node:test';
import zlib from 'node:zlib';
import {
  detectOfficeKind,
  extractTextFromOfficeBuffer,
} from './officeTextExtractor.ts';

function crc32(buf: Buffer): number {
  let c = -1;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let j = 0; j < 8; j++) {
      c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    }
  }
  return (c ^ -1) >>> 0;
}

function buildTestZip(entries: Array<{ name: string; content: string; deflate?: boolean }>): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const rawBuf = Buffer.from(entry.content, 'utf8');
    const crc = crc32(rawBuf);
    const useDeflate = entry.deflate !== false;
    const dataBuf = useDeflate ? zlib.deflateRawSync(rawBuf) : rawBuf;
    const method = useDeflate ? 8 : 0;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(dataBuf.length, 18);
    lfh.writeUInt32LE(rawBuf.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);

    localParts.push(lfh, nameBuf, dataBuf);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(dataBuf.length, 20);
    cdh.writeUInt32LE(rawBuf.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + dataBuf.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

test('detectOfficeKind matches OOXML MIME types and extensions', () => {
  assert.equal(
    detectOfficeKind('application/vnd.openxmlformats-officedocument.wordprocessingml.document'),
    'docx'
  );
  assert.equal(
    detectOfficeKind('application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'),
    'xlsx'
  );
  assert.equal(detectOfficeKind('', 'deck.pptx'), 'pptx');
  assert.equal(detectOfficeKind('application/pdf', 'file.pdf'), null);
});

test('extractTextFromOfficeBuffer extracts DOCX paragraphs and decodes XML entities', () => {
  const zip = buildTestZip([
    {
      name: 'word/document.xml',
      content:
        '<w:document><w:body>' +
        '<w:p><w:r><w:t>Quarterly Revenue &amp; Profit</w:t></w:r></w:p>' +
        '<w:p><w:r><w:t>Total: $42M</w:t></w:r></w:p>' +
        '</w:body></w:document>',
    },
  ]);
  const res = extractTextFromOfficeBuffer(zip, 'docx');
  assert.equal(res.kind, 'docx');
  assert.equal(res.sectionCount, 1);
  assert.match(res.text, /Quarterly Revenue & Profit/);
  assert.match(res.text, /Total: \$42M/);
});

test('extractTextFromOfficeBuffer extracts XLSX shared strings and rows', () => {
  const zip = buildTestZip([
    {
      name: 'xl/sharedStrings.xml',
      content:
        '<sst><si><t>Product</t></si><si><t>Units</t></si><si><t>Widget A</t></si></sst>',
    },
    {
      name: 'xl/worksheets/sheet1.xml',
      content:
        '<worksheet><sheetData>' +
        '<row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row>' +
        '<row><c t="s"><v>2</v></c><c><v>150</v></c></row>' +
        '</sheetData></worksheet>',
    },
  ]);
  const res = extractTextFromOfficeBuffer(zip, 'xlsx');
  assert.equal(res.kind, 'xlsx');
  assert.equal(res.sectionCount, 1);
  assert.match(res.text, /Product \| Units/);
  assert.match(res.text, /Widget A \| 150/);
});

test('extractTextFromOfficeBuffer extracts PPTX slides in numeric order', () => {
  const zip = buildTestZip([
    {
      name: 'ppt/slides/slide2.xml',
      content: '<p:sld><a:p><a:r><a:t>Second Slide Summary</a:t></a:r></a:p></p:sld>',
    },
    {
      name: 'ppt/slides/slide1.xml',
      content: '<p:sld><a:p><a:r><a:t>Welcome Deck Title</a:t></a:r></a:p></p:sld>',
      deflate: false,
    },
  ]);
  const res = extractTextFromOfficeBuffer(zip, 'pptx');
  assert.equal(res.kind, 'pptx');
  assert.equal(res.sectionCount, 2);
  assert.ok(res.text.indexOf('Slide 1') < res.text.indexOf('Slide 2'));
  assert.match(res.text, /Welcome Deck Title/);
  assert.match(res.text, /Second Slide Summary/);
});

test('extractTextFromOfficeBuffer rejects non-ZIP buffers cleanly', () => {
  assert.throws(
    () => extractTextFromOfficeBuffer(Buffer.from('not a zip file'), 'docx'),
    /valid Office ZIP/i
  );
});

test('extractOfficeTextLocally extracts text from a 25 MB media-heavy PPTX in under 250 ms via Blob.slice()', async () => {
  const { extractOfficeTextLocally } = await import('../frontend/utils/clientOfficeExtractor.ts');
  const bigDummyMedia = Buffer.alloc(25 * 1024 * 1024, 0x41);
  const name1 = Buffer.from('ppt/media/image1.bin', 'utf8');
  const name2 = Buffer.from('ppt/slides/slide1.xml', 'utf8');
  const slideRaw = Buffer.from(
    '<p:sld><a:p><a:r><a:t>AI Unit 1: Fast Local Extraction</a:t></a:r></a:p></p:sld>',
    'utf8'
  );
  const slideDeflated = zlib.deflateRawSync(slideRaw);

  const lfh1 = Buffer.alloc(30);
  lfh1.writeUInt32LE(0x04034b50, 0);
  lfh1.writeUInt16LE(20, 4);
  lfh1.writeUInt16LE(0, 8);
  lfh1.writeUInt32LE(crc32(bigDummyMedia), 14);
  lfh1.writeUInt32LE(bigDummyMedia.length, 18);
  lfh1.writeUInt32LE(bigDummyMedia.length, 22);
  lfh1.writeUInt16LE(name1.length, 26);

  const lfh2 = Buffer.alloc(30);
  lfh2.writeUInt32LE(0x04034b50, 0);
  lfh2.writeUInt16LE(20, 4);
  lfh2.writeUInt16LE(8, 8);
  lfh2.writeUInt32LE(crc32(slideRaw), 14);
  lfh2.writeUInt32LE(slideDeflated.length, 18);
  lfh2.writeUInt32LE(slideRaw.length, 22);
  lfh2.writeUInt16LE(name2.length, 26);

  const offset2 = lfh1.length + name1.length + bigDummyMedia.length;
  const cd1 = Buffer.alloc(46);
  cd1.writeUInt32LE(0x02014b50, 0);
  cd1.writeUInt16LE(20, 4);
  cd1.writeUInt16LE(20, 6);
  cd1.writeUInt16LE(0, 10);
  cd1.writeUInt32LE(crc32(bigDummyMedia), 16);
  cd1.writeUInt32LE(bigDummyMedia.length, 20);
  cd1.writeUInt32LE(bigDummyMedia.length, 24);
  cd1.writeUInt16LE(name1.length, 28);
  cd1.writeUInt32LE(0, 42);

  const cd2 = Buffer.alloc(46);
  cd2.writeUInt32LE(0x02014b50, 0);
  cd2.writeUInt16LE(20, 4);
  cd2.writeUInt16LE(20, 6);
  cd2.writeUInt16LE(8, 10);
  cd2.writeUInt32LE(crc32(slideRaw), 16);
  cd2.writeUInt32LE(slideDeflated.length, 20);
  cd2.writeUInt32LE(slideRaw.length, 24);
  cd2.writeUInt16LE(name2.length, 28);
  cd2.writeUInt32LE(offset2, 42);

  const cdBuf = Buffer.concat([cd1, name1, cd2, name2]);
  const cdOffset = offset2 + lfh2.length + name2.length + slideDeflated.length;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(2, 8);
  eocd.writeUInt16LE(2, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(cdOffset, 16);

  const blob = new Blob([lfh1, name1, bigDummyMedia, lfh2, name2, slideDeflated, cdBuf, eocd]);
  const t0 = Date.now();
  const res = await extractOfficeTextLocally(blob, 'pptx');
  const elapsedMs = Date.now() - t0;

  assert.ok(res);
  assert.equal(res.sectionCount, 1);
  assert.match(res.text, /AI Unit 1: Fast Local Extraction/);
  assert.ok(elapsedMs < 250, `Expected <250ms, took ${elapsedMs}ms`);
});

test('extractOfficeTextLocally returns null cleanly on ZIP64 sentinel headers so server handles it', async () => {
  const { extractOfficeTextLocally } = await import('../frontend/utils/clientOfficeExtractor.ts');
  const sig = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0xffff, 10); // ZIP64 entryCount sentinel
  eocd.writeUInt32LE(0xffffffff, 12);
  eocd.writeUInt32LE(0xffffffff, 16);
  const res = await extractOfficeTextLocally(new Blob([sig, eocd]), 'pptx');
  assert.equal(res, null);
});

