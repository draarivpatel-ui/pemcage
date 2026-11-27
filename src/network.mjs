/* Minimal IP and host classification used for certificate URL and SAN SSRF checks. */

export function parseIpv4Address(text) {
  if (typeof text !== 'string' || text.length === 0 || text.length > 15) return null;
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const bytes = [];
  for (const part of parts) {
    if (!/^[0-9]{1,3}$/u.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const value = Number(part);
    if (value > 255) return null;
    bytes.push(value);
  }
  return bytes;
}

function parseIpv4Tail(text) {
  const bytes = parseIpv4Address(text);
  if (bytes === null) return null;
  return [(bytes[0] << 8) | bytes[1], (bytes[2] << 8) | bytes[3]];
}

export function parseIpv6Address(text) {
  if (typeof text !== 'string' || text.length === 0 || text.length > 45 || text.includes('%')) return null;
  const compressionCount = (text.match(/::/gu) || []).length;
  if (compressionCount > 1) return null;
  const compressed = text.includes('::');
  const sides = text.split('::');
  const headText = compressed ? sides[0] : text;
  const tailText = compressed ? sides.slice(1).join('') : '';
  const parseSide = (side) => {
    if (side === '') return [];
    const pieces = side.split(':');
    if (pieces.some((piece) => piece === '')) return null;
    const groups = [];
    for (let index = 0; index < pieces.length; index += 1) {
      const piece = pieces[index];
      if (piece.includes('.')) {
        if (index !== pieces.length - 1) return null;
        const ipv4 = parseIpv4Tail(piece);
        if (ipv4 === null) return null;
        groups.push(...ipv4);
      } else {
        if (!/^[0-9A-Fa-f]{1,4}$/u.test(piece)) return null;
        groups.push(Number.parseInt(piece, 16));
      }
    }
    return groups;
  };
  const head = parseSide(headText);
  const tail = parseSide(tailText);
  if (head === null || tail === null) return null;
  let groups;
  if (compressed) {
    const zeros = 8 - head.length - tail.length;
    if (zeros < 1) return null;
    groups = head.concat(Array.from({ length: zeros }, () => 0), tail);
  } else {
    groups = head;
  }
  if (groups.length !== 8) return null;
  const bytes = [];
  for (const group of groups) {
    bytes.push((group >> 8) & 0xff, group & 0xff);
  }
  return bytes;
}

export function isCloudMetadataIpv4(bytes) {
  return bytes[0] === 169 && bytes[1] === 254 && (bytes[2] === 169 || bytes[2] === 170) && (bytes[3] === 254 || bytes[3] === 23);
}

export function isInternalIpv4(bytes) {
  if (isCloudMetadataIpv4(bytes)) return true;
  const first = bytes[0];
  const second = bytes[1];
  return first === 0 ||
    first === 10 ||
    first === 127 ||
    (first === 169 && second === 254) ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168) ||
    (first === 100 && second >= 64 && second <= 127) ||
    (first === 192 && second === 0) ||
    (first === 198 && (second === 18 || second === 19)) ||
    first >= 224;
}

export function isInternalIpv6(bytes) {
  const allZero = bytes.every((byte) => byte === 0);
  if (allZero) return true;
  if (bytes.slice(0, 15).every((byte) => byte === 0) && bytes[15] === 1) return true;
  if ((bytes[0] & 0xfe) === 0xfc) return true;
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) return true;
  if (bytes[0] === 0xff) return true;
  const firstTenZero = bytes.slice(0, 10).every((byte) => byte === 0);
  const mappedPrefix = firstTenZero && bytes[10] === 0xff && bytes[11] === 0xff;
  if (mappedPrefix) return isInternalIpv4(bytes.slice(12));
  const compatiblePrefix = bytes.slice(0, 12).every((byte) => byte === 0);
  if (compatiblePrefix) return isInternalIpv4(bytes.slice(12));
  const translatedPrefix = bytes[0] === 0x00 && bytes[1] === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b && bytes.slice(4, 12).every((byte) => byte === 0);
  if (translatedPrefix) return isInternalIpv4(bytes.slice(12));
  const sixToFour = bytes[0] === 0x20 && bytes[1] === 0x02;
  if (sixToFour && isInternalIpv4(bytes.slice(2, 6))) return true;
  const teredo = bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] === 0x00 && bytes[3] === 0x00;
  if (teredo) {
    const serverIpv4 = bytes.slice(4, 8);
    const clientIpv4 = bytes.slice(12).map((byte) => byte ^ 0xff);
    if (isInternalIpv4(serverIpv4) || isInternalIpv4(clientIpv4)) return true;
  }
  return false;
}

export function classifyIpAddress(text) {
  const ipv4 = parseIpv4Address(text);
  if (ipv4 !== null) {
    return {
      version: 4,
      bytes: ipv4,
      internal: isInternalIpv4(ipv4),
      metadata: isCloudMetadataIpv4(ipv4)
    };
  }
  const ipv6 = parseIpv6Address(text);
  if (ipv6 !== null) {
    return {
      version: 6,
      bytes: ipv6,
      internal: isInternalIpv6(ipv6),
      metadata: false
    };
  }
  return null;
}

export function normalizeUrlHostname(hostname) {
  if (typeof hostname !== 'string') return '';
  let host = hostname;
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  return host.endsWith('.') ? host.slice(0, -1).toLowerCase() : host.toLowerCase();
}

export function isInternalHostname(hostname) {
  const host = normalizeUrlHostname(hostname);
  if (host.length === 0) return true;
  const ip = classifyIpAddress(host);
  if (ip !== null) return ip.internal;
  if (host === 'localhost' || host === 'metadata.google.internal') return true;
  if (!host.includes('.')) return true;
  return host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan') ||
    host.endsWith('.corp') ||
    host.endsWith('.home.arpa');
}
