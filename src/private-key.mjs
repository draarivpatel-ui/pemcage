/* Structural detectors for private-key material hidden under public labels. */

const OPENSSH_PRIVATE_KEY_MAGIC = Buffer.from('openssh-key-v1\u0000', 'ascii');

function isUniversal(node, tagNumber) {
  return node && node.tagClass === 'universal' && node.tagNumber === tagNumber && !node.constructed;
}

function isSequence(node) {
  return node && node.tagClass === 'universal' && node.tagNumber === 16 && node.constructed;
}

function isInteger(node) {
  return isUniversal(node, 2);
}

function isOctetString(node) {
  return isUniversal(node, 4);
}

function integerIs(node, value) {
  if (!isInteger(node) || node.value.length === 0 || node.value.length > 2) return false;
  let current = 0;
  for (const byte of node.value) current = current * 256 + byte;
  return current === value;
}

function algorithmIdentifierShape(node) {
  return isSequence(node) && node.children.length >= 1 && isUniversal(node.children[0], 6);
}

export function hasOpenSshPrivateKeyMagic(bytes) {
  if (bytes.length < OPENSSH_PRIVATE_KEY_MAGIC.length) return false;
  for (let index = 0; index < OPENSSH_PRIVATE_KEY_MAGIC.length; index += 1) {
    if (bytes[index] !== OPENSSH_PRIVATE_KEY_MAGIC[index]) return false;
  }
  return true;
}

export function classifyPrivateKeyRoot(root) {
  if (!isSequence(root)) return null;
  const children = root.children;

  if (children.length >= 9 && children.slice(0, 9).every(isInteger) && (integerIs(children[0], 0) || integerIs(children[0], 1))) {
    return 'PKCS#1 RSA';
  }

  if (children.length === 6 && children.every(isInteger) && integerIs(children[0], 0)) {
    return 'DSA';
  }

  if ((children.length === 3 || children.length === 4) &&
    (integerIs(children[0], 0) || integerIs(children[0], 1)) &&
    algorithmIdentifierShape(children[1]) &&
    isOctetString(children[2]) &&
    (children.length === 3 || (children[3].tagClass === 'context' && children[3].tagNumber === 0))) {
    return 'PKCS#8';
  }

  if (children.length === 2 && algorithmIdentifierShape(children[0]) && isOctetString(children[1])) {
    return 'encrypted PKCS#8';
  }

  const sec1Options = children.slice(2);
  const sec1OptionTags = sec1Options.map((child) => child.tagNumber);
  if (children.length >= 2 && children.length <= 4 &&
    integerIs(children[0], 1) &&
    isOctetString(children[1]) &&
    sec1Options.every((child) => child.tagClass === 'context' && (child.tagNumber === 0 || child.tagNumber === 1)) &&
    new Set(sec1OptionTags).size === sec1OptionTags.length &&
    sec1OptionTags.every((tag, index) => index === 0 || tag > sec1OptionTags[index - 1])) {
    return 'SEC1 EC';
  }

  return null;
}

function canonicalSequenceTlv(body) {
  const length = body.length;
  if (length < 128) return Buffer.concat([Buffer.from([0x30, length]), body]);
  const lengthBytes = [];
  let remaining = length;
  while (remaining > 0) {
    lengthBytes.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  return Buffer.concat([Buffer.from([0x30, 0x80 + lengthBytes.length, ...lengthBytes]), body]);
}

export function firstSequenceForSecretDetection(bytes) {
  if (bytes.length < 2 || bytes[0] !== 0x30) return null;
  const firstLength = bytes[1];
  let length;
  let valueOffset;
  if ((firstLength & 0x80) === 0) {
    length = firstLength;
    valueOffset = 2;
  } else {
    const count = firstLength & 0x7f;
    if (count === 0 || count > 8 || bytes.length < 2 + count) return null;
    length = 0;
    for (let index = 0; index < count; index += 1) length = length * 256 + bytes[2 + index];
    if (!Number.isSafeInteger(length)) return null;
    valueOffset = 2 + count;
  }
  const end = valueOffset + length;
  if (!Number.isSafeInteger(end) || end > bytes.length) return null;
  return canonicalSequenceTlv(bytes.subarray(valueOffset, end));
}
