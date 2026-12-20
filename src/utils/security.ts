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
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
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

  // IPv4 dotted quad check
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true; // link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  }

  // Decimal/hex integer IPv4 obfuscation (e.g. http://2130706433 or 0x7f000001)
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/.test(host)) {
    return true;
  }

  // IPv6 private/link-local/mapped ranges
  if (host.startsWith('fe80:') || host.startsWith('fc') || host.startsWith('fd') || host.startsWith('::ffff:127.') || host.startsWith('::ffff:10.') || host.startsWith('::ffff:169.254.') || host.startsWith('::ffff:192.168.')) {
    return true;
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

export const ALLOWED_BINARY_ATTACHMENT_MIMES = new Set([
  ...ALLOWED_RASTER_IMAGE_MIMES,
  'application/pdf',
]);

export function normalizeMimeType(mime: string): string {
  return (mime || '').split(';')[0].trim().toLowerCase();
}

export function isAllowedRasterImageMime(mime: string): boolean {
  return ALLOWED_RASTER_IMAGE_MIMES.has(normalizeMimeType(mime));
}

export function isAllowedBinaryMime(mime: string): boolean {
  return ALLOWED_BINARY_ATTACHMENT_MIMES.has(normalizeMimeType(mime));
}

