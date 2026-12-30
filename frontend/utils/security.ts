const ALLOWED_SVG_TAGS = new Set([
  'svg',
  'g',
  'path',
  'rect',
  'circle',
  'ellipse',
  'line',
  'polyline',
  'polygon',
  'text',
  'tspan',
  'defs',
  'lineargradient',
  'radialgradient',
  'stop',
  'clippath',
  'mask',
  'title',
  'desc',
  'marker',
  'symbol',
  'pattern',
]);

const FORBIDDEN_SVG_SUBTREES = new Set([
  'script',
  'foreignobject',
  'iframe',
  'object',
  'embed',
  'meta',
  'link',
  'base',
  'style',
  'use',
  'image',
  'feimage',
  'audio',
  'video',
  'set',
  'animate',
  'animatetransform',
  'animatemotion',
]);

const ALLOWED_SVG_ATTRS = new Set([
  'xmlns',
  'viewbox',
  'width',
  'height',
  'x',
  'y',
  'x1',
  'y1',
  'x2',
  'y2',
  'cx',
  'cy',
  'r',
  'rx',
  'ry',
  'd',
  'points',
  'fill',
  'fill-opacity',
  'fill-rule',
  'stroke',
  'stroke-width',
  'stroke-opacity',
  'stroke-linecap',
  'stroke-linejoin',
  'stroke-dasharray',
  'stroke-dashoffset',
  'opacity',
  'transform',
  'font-family',
  'font-size',
  'font-weight',
  'font-style',
  'text-anchor',
  'dominant-baseline',
  'letter-spacing',
  'dx',
  'dy',
  'offset',
  'stop-color',
  'stop-opacity',
  'gradientunits',
  'gradienttransform',
  'id',
  'class',
  'clip-path',
  'mask',
  'marker-start',
  'marker-end',
  'marker-mid',
  'markerwidth',
  'markerheight',
  'refx',
  'refy',
  'orient',
  'preserveaspectratio',
  'role',
  'aria-label',
  'aria-hidden',
  'spreadmethod',
  'patternunits',
  'patterncontentunits',
  'fx',
  'fy',
]);

const HTML_ENTITY_DECODE_MAP: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
};

function decodeBasicEntities(input: string): string {
  return input
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
    })
    .replace(/&#([0-9]+);?/g, (_, dec) => {
      const code = parseInt(dec, 10);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
    })
    .replace(/&(amp|lt|gt|quot|apos);/gi, (_, name) => HTML_ENTITY_DECODE_MAP[name.toLowerCase()] || '');
}

function isSafeSvgAttrValue(name: string, rawValue: string): boolean {
  const decoded = decodeBasicEntities(rawValue).replace(/\s+/g, '').toLowerCase();
  if (
    decoded.includes('javascript:') ||
    decoded.includes('vbscript:') ||
    decoded.includes('expression(') ||
    decoded.includes('@import') ||
    decoded.includes('data:text/html') ||
    decoded.includes('data:image/svg')
  ) {
    return false;
  }
  // Allow only fragment-local url(#id) references inside SVG paint/clip/mask attributes
  if (decoded.includes('url(')) {
    const urls = decoded.match(/url\(([^)]*)\)/g) || [];
    for (const u of urls) {
      const inner = u.slice(4, -1).replace(/["']/g, '');
      if (!inner.startsWith('#')) return false;
    }
  }
  if (name === 'id' || name === 'class') {
    return /^[a-zA-Z0-9_\-\s]{1,120}$/.test(rawValue);
  }
  return true;
}

function escapeXmlAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function sanitizeSvgWithDomParser(rawSvg: string): string | null {
  const parser = new DOMParser();
  const doc = parser.parseFromString(rawSvg, 'image/svg+xml');
  if (doc.querySelector('parsererror')) return null;

  const root = doc.documentElement;
  if (!root || root.tagName.toLowerCase() !== 'svg') return null;

  const cleanNode = (el: Element): void => {
    const children = Array.from(el.children);
    for (const child of children) {
      const tag = child.tagName.toLowerCase();
      if (FORBIDDEN_SVG_SUBTREES.has(tag) || !ALLOWED_SVG_TAGS.has(tag)) {
        child.remove();
        continue;
      }
      cleanNode(child);
    }

    for (const attr of Array.from(el.attributes)) {
      const attrName = attr.name.toLowerCase();
      if (attrName.startsWith('on') || !ALLOWED_SVG_ATTRS.has(attrName)) {
        el.removeAttribute(attr.name);
        continue;
      }
      if (!isSafeSvgAttrValue(attrName, attr.value)) {
        el.removeAttribute(attr.name);
      }
    }
  };

  cleanNode(root);
  if (!root.getAttribute('xmlns')) {
    root.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  }
  return new XMLSerializer().serializeToString(root);
}

function sanitizeSvgFallbackStrict(rawSvg: string): string | null {
  // Deterministic allowlist sanitizer for non-DOM environments (Node unit tests / SSR)
  let work = rawSvg;
  // Iteratively strip forbidden subtrees to neutralize nested payloads like <scr<script>ipt>
  for (let pass = 0; pass < 4; pass++) {
    const prev = work;
    work = work
      .replace(/<!--[\s\S]*?-->/g, '')
      .replace(
        /<(script|foreignObject|iframe|object|embed|meta|link|base|style|use|image|feImage|audio|video|set|animate|animateTransform|animateMotion)\b(?:[^>]*[^/>])?>[\s\S]*?<\/\1>/gi,
        ''
      )
      .replace(
        /<(script|foreignObject|iframe|object|embed|meta|link|base|style|use|image|feImage|audio|video|set|animate|animateTransform|animateMotion)\b[^>]*\/?>/gi,
        ''
      );
    if (work === prev) break;
  }

  // Rebuild tags strictly against allowlist (also drop malformed partial tags like "<scr")
  let rootSeen = false;
  const rebuilt = work
    .replace(/<scr(?:ipt)?\b/gi, '')
    .replace(/<(\/?)([a-zA-Z][a-zA-Z0-9:-]*)([^>]*)>/g, (_full, slash, rawTag, rawAttrs) => {
    const tag = String(rawTag).toLowerCase();
    if (!ALLOWED_SVG_TAGS.has(tag)) return '';
    if (tag === 'svg') rootSeen = true;
    if (slash) return `</${tag}>`;

    const isSelfClosing = /\/\s*$/.test(rawAttrs);
    const attrStr = String(rawAttrs).replace(/\/\s*$/, '');
    const safeAttrs: string[] = [];
    const attrRegex = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g;
    let m: RegExpExecArray | null;
    while ((m = attrRegex.exec(attrStr)) !== null) {
      const name = m[1].toLowerCase();
      const val = m[2] ?? m[3] ?? m[4] ?? '';
      if (name.startsWith('on') || !ALLOWED_SVG_ATTRS.has(name)) continue;
      if (!isSafeSvgAttrValue(name, val)) continue;
      safeAttrs.push(`${name}="${escapeXmlAttr(val)}"`);
    }
    const joined = safeAttrs.length > 0 ? ' ' + safeAttrs.join(' ') : '';
    return `<${tag}${joined}${isSelfClosing ? '/>' : '>'}`;
  });

  if (!rootSeen || !/^<svg[\s>]/i.test(rebuilt.trim())) return null;
  return rebuilt.trim();
}

export function isPrivateOrLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!host) return true;
  if (
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host === '::' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal' ||
    host === 'metadata'
  ) {
    return true;
  }

  const isPrivateIpv4Octets = (a: number, b: number): boolean => {
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true; // link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking RFC 2544
    if (a >= 224) return true; // multicast (224-239), reserved (240-255), broadcast
    return false;
  };

  // IPv4 dotted quad check (including octal/leading-zero notation like 0177.0.0.1 and hex octets like 0x7f.0.0.1)
  const ipv4 = host.match(/^(0x[0-9a-f]+|\d{1,4})\.(0x[0-9a-f]+|\d{1,4})\.(0x[0-9a-f]+|\d{1,4})\.(0x[0-9a-f]+|\d{1,4})$/);
  if (ipv4) {
    const octets = ipv4.slice(1).map((part) => {
      if (part.startsWith('0x')) return parseInt(part, 16);
      if (part.length > 1 && part.startsWith('0')) {
        return /^[0-7]+$/.test(part) ? parseInt(part, 8) : NaN;
      }
      return Number(part);
    });
    if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    if (isPrivateIpv4Octets(octets[0], octets[1])) return true;
  }

  // Decimal/hex integer or short-form IPv4 obfuscation (e.g. 2130706433, 0x7f000001, 127.1)
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/.test(host) || /^(?:0[0-7]*|\d+)(?:\.(?:0[0-7]*|\d+)){1,2}$/.test(host)) {
    return true;
  }

  // IPv6 private/link-local/multicast/unspecified/mapped ranges (both dotted and hex-normalized by WHATWG URL)
  if (
    /^fe[89ab][0-9a-f]?:/.test(host) ||
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    host.startsWith('ff') ||
    host === '0:0:0:0:0:0:0:1' ||
    host === '0:0:0:0:0:0:0:0'
  ) {
    return true;
  }

  const mappedDotted = host.match(/^::ffff:(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (mappedDotted) {
    const a = Number(mappedDotted[1]);
    const b = Number(mappedDotted[2]);
    if (isPrivateIpv4Octets(a, b)) return true;
  }

  // WHATWG URL converts ::ffff:127.0.0.1 to ::ffff:7f00:1
  const mappedHex = host.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const a = (hi >> 8) & 0xff;
    const b = hi & 0xff;
    if (isPrivateIpv4Octets(a, b)) return true;
  }

  return false;
}

export function toSafeHttpUrl(rawUrl: unknown, options?: { blockPrivateHosts?: boolean }): string | null {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (parsed.username || parsed.password) {
      return null;
    }
    if (options?.blockPrivateHosts && isPrivateOrLoopbackHost(parsed.hostname)) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function sanitizeSvgMarkup(rawSvg: string): string | null {
  if (typeof rawSvg !== 'string') return null;
  const trimmed = rawSvg.trim();
  if (!trimmed || trimmed.length > 250_000) return null;
  if (!/^<svg[\s>]/i.test(trimmed)) return null;

  if (typeof DOMParser !== 'undefined' && typeof XMLSerializer !== 'undefined') {
    const domResult = sanitizeSvgWithDomParser(trimmed);
    if (domResult) return domResult;
    // Do not fall back to partial output on malformed XML; run strict allowlist fallback only if valid structure
    return sanitizeSvgFallbackStrict(trimmed);
  }
  return sanitizeSvgFallbackStrict(trimmed);
}

export function sanitizeSvgToDataUrl(rawSvg: string): string | null {
  const cleaned = sanitizeSvgMarkup(rawSvg);
  if (!cleaned) return null;
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(cleaned)}`;
}

export function sanitizeFilename(rawName: string, fallback = 'nexus-artifact'): string {
  const base = (rawName || fallback)
    .replace(/[\0\r\n\t/\\]/g, '_')
    .replace(/\.\.+/g, '_')
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 80);
  return base || fallback;
}

export function escapeXmlText(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

export const ALLOWED_RASTER_IMAGE_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
]);

export const ALLOWED_AUDIO_ATTACHMENT_MIMES = new Set([
  'audio/webm',
  'audio/mp4',
  'audio/ogg',
  'audio/wav',
  'audio/mpeg',
]);

export const ALLOWED_BINARY_ATTACHMENT_MIMES = new Set([
  ...ALLOWED_RASTER_IMAGE_MIMES,
  ...ALLOWED_AUDIO_ATTACHMENT_MIMES,
  'application/pdf',
]);

export const ALLOWED_OFFICE_DOCUMENT_MIMES = new Set([
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
]);

export function normalizeMimeType(mime: string): string {
  const norm = (mime || '').split(';')[0].trim().toLowerCase();
  if (norm === 'image/jpg' || norm === 'image/pjpeg') return 'image/jpeg';
  if (norm === 'image/x-png') return 'image/png';
  if (norm === 'audio/x-m4a' || norm === 'audio/m4a') return 'audio/mp4';
  if (norm === 'audio/wave' || norm === 'audio/x-wav') return 'audio/wav';
  if (norm === 'audio/mp3' || norm === 'audio/x-mp3' || norm === 'audio/mpeg3') return 'audio/mpeg';
  if (norm === 'audio/x-ogg') return 'audio/ogg';
  if (norm === 'application/x-pdf') return 'application/pdf';
  return norm;
}

const EXTENSION_MIME_MAP: Record<string, string> = {
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  webp: 'image/webp',
  gif: 'image/gif',
  pdf: 'application/pdf',
  mp3: 'audio/mpeg',
  wav: 'audio/wav',
  m4a: 'audio/mp4',
  mp4: 'audio/mp4',
  ogg: 'audio/ogg',
  oga: 'audio/ogg',
  webm: 'audio/webm',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  txt: 'text/plain',
  md: 'text/markdown',
  markdown: 'text/markdown',
  csv: 'text/csv',
  tsv: 'text/tab-separated-values',
  json: 'application/json',
  xml: 'application/xml',
  yaml: 'text/yaml',
  yml: 'text/yaml',
  log: 'text/plain',
  html: 'text/html',
  htm: 'text/html',
  css: 'text/css',
  js: 'text/javascript',
  mjs: 'text/javascript',
  cjs: 'text/javascript',
  jsx: 'text/javascript',
  ts: 'text/typescript',
  tsx: 'text/typescript',
  py: 'text/x-python',
  java: 'text/x-java-source',
  c: 'text/x-c',
  h: 'text/x-c',
  cpp: 'text/x-c++src',
  hpp: 'text/x-c++hdr',
  cs: 'text/x-csharp',
  go: 'text/x-go',
  rs: 'text/x-rust',
  rb: 'text/x-ruby',
  php: 'text/x-php',
  sql: 'application/sql',
  sh: 'text/x-shellscript',
  bash: 'text/x-shellscript',
  ini: 'text/plain',
  toml: 'text/plain',
  env: 'text/plain',
  svg: 'image/svg+xml',
  heic: 'image/heic',
  heif: 'image/heif',
  bmp: 'image/bmp',
  tiff: 'image/tiff',
  tif: 'image/tiff',
};

const UNSUPPORTED_BINARY_EXTENSIONS = new Set([
  'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz',
  'exe', 'dll', 'so', 'dylib', 'bin', 'dmg', 'iso', 'apk', 'msi',
  'doc', 'xls', 'ppt', 'odt', 'ods', 'odp', 'rtf', 'pages', 'numbers', 'key',
  'mov', 'avi', 'mkv', 'wmv', 'flv', 'flac', 'aac', 'wma',
  'sqlite', 'db', 'wasm', 'class', 'pyc', 'o', 'a',
  'ttf', 'otf', 'woff', 'woff2', 'eot', 'ico', 'psd', 'ai', 'sketch', 'fig',
]);

export function getFileExtension(filename: string): string {
  const base = (filename || '').split(/[\\/]/).pop() || '';
  const dot = base.lastIndexOf('.');
  if (dot <= 0 || dot === base.length - 1) return '';
  return base.slice(dot + 1).toLowerCase();
}

export function inferMimeTypeFromFilename(filename: string, rawMime?: string): string {
  const norm = normalizeMimeType(rawMime || '');
  if (norm && norm !== 'application/octet-stream') return norm;
  const ext = getFileExtension(filename);
  return EXTENSION_MIME_MAP[ext] || norm || 'text/plain';
}

export function isOfficeDocumentMime(mime: string, filename?: string): boolean {
  const norm = normalizeMimeType(mime);
  if (ALLOWED_OFFICE_DOCUMENT_MIMES.has(norm)) return true;
  if (!filename) return false;
  const ext = getFileExtension(filename);
  return ext === 'docx' || ext === 'xlsx' || ext === 'pptx';
}

export function isUnsupportedBinaryFile(mime: string, filename?: string): boolean {
  const norm = normalizeMimeType(mime);
  if (isAllowedBinaryMime(norm) || isOfficeDocumentMime(norm, filename)) return false;
  if (norm.startsWith('video/') || norm.startsWith('font/')) return true;
  const ext = getFileExtension(filename || '');
  return UNSUPPORTED_BINARY_EXTENSIONS.has(ext);
}

export function isAllowedRasterImageMime(mime: string): boolean {
  return ALLOWED_RASTER_IMAGE_MIMES.has(normalizeMimeType(mime));
}

export function isAllowedAudioMime(mime: string): boolean {
  return ALLOWED_AUDIO_ATTACHMENT_MIMES.has(normalizeMimeType(mime));
}

export function isAllowedBinaryMime(mime: string): boolean {
  return ALLOWED_BINARY_ATTACHMENT_MIMES.has(normalizeMimeType(mime));
}

function decodeBase64PrefixBytes(dataBase64: string, maxBytes = 16): Uint8Array | null {
  if (typeof dataBase64 !== 'string') return null;
  const cleaned = dataBase64.replace(/\s+/g, '');
  if (!cleaned || cleaned.length < 8) return null;
  // Decode only the prefix needed for magic-byte inspection (4 base64 chars -> 3 bytes)
  const prefixChars = Math.ceil(maxBytes / 3) * 4;
  const slice = cleaned.slice(0, prefixChars);
  if (!/^[A-Za-z0-9+/=]+$/.test(slice)) return null;
  try {
    if (typeof Buffer !== 'undefined') {
      return new Uint8Array(Buffer.from(slice, 'base64'));
    }
    const bin = atob(slice);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export function isValidBase64Payload(dataBase64: string): boolean {
  if (typeof dataBase64 !== 'string') return false;
  const trimmed = dataBase64.trim();
  if (trimmed.length < 8) return false;
  // Allow standard base64 alphabet with optional whitespace/line breaks and trailing padding
  return /^[A-Za-z0-9+/\s]+={0,2}$/.test(trimmed);
}

export function verifyBinaryMagicBytes(mime: string, dataBase64: string): boolean {
  const norm = normalizeMimeType(mime);
  if (!ALLOWED_BINARY_ATTACHMENT_MIMES.has(norm)) return false;
  const bytes = decodeBase64PrefixBytes(dataBase64, 16);
  if (!bytes || bytes.length < 4) return false;

  switch (norm) {
    case 'image/png':
      return (
        bytes.length >= 8 &&
        bytes[0] === 0x89 &&
        bytes[1] === 0x50 &&
        bytes[2] === 0x4e &&
        bytes[3] === 0x47 &&
        bytes[4] === 0x0d &&
        bytes[5] === 0x0a &&
        bytes[6] === 0x1a &&
        bytes[7] === 0x0a
      );
    case 'image/jpeg':
      return bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
    case 'image/gif':
      return (
        bytes.length >= 6 &&
        bytes[0] === 0x47 &&
        bytes[1] === 0x49 &&
        bytes[2] === 0x46 &&
        bytes[3] === 0x38 &&
        (bytes[4] === 0x37 || bytes[4] === 0x39) &&
        bytes[5] === 0x61
      );
    case 'image/webp':
      return (
        bytes.length >= 12 &&
        bytes[0] === 0x52 &&
        bytes[1] === 0x49 &&
        bytes[2] === 0x46 &&
        bytes[3] === 0x46 &&
        bytes[8] === 0x57 &&
        bytes[9] === 0x45 &&
        bytes[10] === 0x42 &&
        bytes[11] === 0x50
      );
    case 'application/pdf':
      return (
        bytes.length >= 5 &&
        bytes[0] === 0x25 &&
        bytes[1] === 0x50 &&
        bytes[2] === 0x44 &&
        bytes[3] === 0x46 &&
        bytes[4] === 0x2d
      );
    case 'audio/webm':
      // Matroska / WebM EBML header
      return bytes[0] === 0x1a && bytes[1] === 0x45 && bytes[2] === 0xdf && bytes[3] === 0xa3;
    case 'audio/ogg':
      // OggS container header
      return bytes[0] === 0x4f && bytes[1] === 0x67 && bytes[2] === 0x67 && bytes[3] === 0x53;
    case 'audio/wav':
      return (
        bytes.length >= 12 &&
        bytes[0] === 0x52 &&
        bytes[1] === 0x49 &&
        bytes[2] === 0x46 &&
        bytes[3] === 0x46 &&
        bytes[8] === 0x57 &&
        bytes[9] === 0x41 &&
        bytes[10] === 0x56 &&
        bytes[11] === 0x45
      );
    case 'audio/mp4':
      // ISO BMFF box ("ftyp" at offset 4)
      return (
        bytes.length >= 8 &&
        bytes[4] === 0x66 &&
        bytes[5] === 0x74 &&
        bytes[6] === 0x79 &&
        bytes[7] === 0x70
      );
    case 'audio/mpeg':
      // ID3 tag or MPEG audio frame sync
      return (
        (bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33) ||
        (bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0)
      );
    default:
      return false;
  }
}

