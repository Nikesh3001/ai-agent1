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
