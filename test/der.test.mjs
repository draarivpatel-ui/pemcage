import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CODE,
  PemCageError,
  auditDer,
  decodeOidBytes,
  isSafeDer,
  parseDer,
  validateDer
} from '../src/index.mjs';
import { nullDer, octetString, seq } from './fixtures.mjs';

function bytes(hex) {
  return Buffer.from(hex.replace(/\s+/gu, ''), 'hex');
}

function codes(report) {
  return report.findings.map((finding) => finding.code);
}

function hasCode(report, code) {
  return codes(report).includes(code);
}

function lengthByteSize(length) {
  if (length < 128) return 1;
  let count = 0;
  let remaining = length;
  while (remaining > 0) {
    count += 1;
    remaining = Math.floor(remaining / 256);
  }
  return count + 1;
}

function writeLength(buffer, position, length) {
  if (length < 128) {
    buffer[position] = length;
    return position + 1;
  }
  const bytesNeeded = lengthByteSize(length) - 1;
  buffer[position] = 0x80 + bytesNeeded;
  for (let index = bytesNeeded; index >= 1; index -= 1) {
    buffer[position + index] = length & 0xff;
    length = Math.floor(length / 256);
  }
  return position + 1 + bytesNeeded;
}

function nestedSequence(depth) {
  const lengths = [];
  let contentLength = 2;
  for (let index = 0; index < depth; index += 1) {
    lengths.unshift(contentLength);
    contentLength += lengthByteSize(contentLength) + 1;
  }
  const output = Buffer.alloc(contentLength);
  let position = 0;
  for (const length of lengths) {
    output[position] = 0x30;
    position = writeLength(output, position + 1, length);
  }
  output[position] = 0x05;
  output[position + 1] = 0;
  return output;
}

test('NULL parses as a valid minimal DER root', () => {
  const parsed = parseDer(bytes('0500'));
  assert.equal(parsed.root.tagClass, 'universal');
  assert.equal(parsed.root.tagNumber, 5);
  assert.equal(parsed.root.constructed, false);
  assert.equal(parsed.nodeCount, 1);
  assert.equal(parsed.maxDepth, 0);
});

for (const valid of [
  ['boolean false', '010100'],
  ['boolean true', '0101ff'],
  ['integer zero', '020100'],
  ['integer positive', '020101'],
  ['integer positive sign padding', '02020080'],
  ['integer negative', '0201ff'],
  ['integer negative sign padding', '0202ff7f'],
  ['octet string', '0402aabb'],
  ['bit string no unused bits', '030300ffff'],
  ['bit string canonical padding', '030204f0'],
  ['utf8 string', '0c03616263'],
  ['printable string', '1303616263'],
  ['ia5 string', '1603616263'],
  ['utc time', '170d3235303130313030303030305a'],
  ['generalized time', '180f32303235303130313030303030305a'],
  ['empty sequence', '3000'],
  ['empty set', '3100'],
  ['application primitive tag', '4000'],
  ['application high tag', '5f1f00'],
  ['context primitive tag', '8000']
]) {
  test('valid DER accepted: ' + valid[0], () => {
    assert.equal(auditDer(bytes(valid[1])).ok, true);
  });
}

test('nested SEQUENCE parses into an immutable tree', () => {
  const input = seq(seq(nullDer()), octetString(Buffer.from([1])));
  const parsed = parseDer(input);
  assert.equal(parsed.root.children.length, 2);
  assert.equal(parsed.root.children[0].children[0].tagNumber, 5);
  assert.equal(Object.isFrozen(parsed.root), true);
  assert.equal(Object.isFrozen(parsed.root.children), true);
});

test('DER parser copies input bytes before producing nodes', () => {
  const input = bytes('0402aabb');
  const parsed = parseDer(input);
  input.fill(0);
  assert.deepEqual(Array.from(parsed.root.value), [0xaa, 0xbb]);
});

test('decodeOidBytes decodes a canonical OID', () => {
  assert.equal(decodeOidBytes(bytes('2a864886f70d010101')), '1.2.840.113549.1.1.1');
});

test('decodeOidBytes rejects malformed base128 input', () => {
  assert.equal(decodeOidBytes(bytes('2a80')), null);
});

for (const value of [1, 2, 3, 15, 16, 31, 32, 63, 64, 127, 128, 191, 254]) {
  test('non-canonical BOOLEAN rejected: ' + value, () => {
    const input = Buffer.from([0x01, 0x01, value]);
    const report = auditDer(input);
    assert.equal(hasCode(report, CODE.DER_BOOLEAN_NONCANONICAL), true);
  });
}

for (const invalid of [
  ['empty integer', '0200'],
  ['positive non-minimal padding', '0202007f'],
  ['positive double zero padding', '020300007f'],
  ['negative non-minimal padding', '0202ff80'],
  ['negative double ff padding', '0203ffff80']
]) {
  test('non-canonical INTEGER rejected: ' + invalid[0], () => {
    assert.equal(hasCode(auditDer(bytes(invalid[1])), CODE.DER_INTEGER_NONCANONICAL), true);
  });
}

for (const invalid of [
  ['empty bit string', '0300'],
  ['unused bits above seven', '030208ff'],
  ['nonzero low padding bit one', '030204f1'],
  ['nonzero low padding bit seven', '030207fe'],
  ['empty bits with nonzero unused count', '030107']
]) {
  test('invalid BIT STRING rejected: ' + invalid[0], () => {
    assert.equal(hasCode(auditDer(bytes(invalid[1])), CODE.DER_BITSTRING_INVALID), true);
  });
}

for (const invalid of [
  ['empty oid', '0600'],
  ['leading zero subidentifier', '06032a8001'],
  ['unterminated subidentifier', '06022a81'],
  ['oversized subidentifier', '060bff8f8f8f8f8f8f8f8f8f7f']
]) {
  test('malformed OID rejected: ' + invalid[0], () => {
    assert.equal(hasCode(auditDer(bytes(invalid[1])), CODE.DER_OID_MALFORMED), true);
  });
}

for (const validOid of ['06012a', '06032a0304', '0603883703']) {
  test('canonical OID accepted: ' + validOid, () => {
    assert.equal(auditDer(bytes(validOid)).ok, true);
  });
}

test('indefinite length encoding is rejected', () => {
  assert.equal(hasCode(auditDer(bytes('308005000000')), CODE.DER_INDEFINITE_LENGTH), true);
});

test('long-form length for a short length is rejected as non-minimal', () => {
  assert.equal(hasCode(auditDer(bytes('308103020101')), CODE.DER_NON_MINIMAL_LENGTH), true);
});

test('leading zero in multi-byte length is rejected', () => {
  assert.equal(hasCode(auditDer(bytes('308200800101')), CODE.DER_LEADING_ZERO_LENGTH), true);
});

test('overlong length octet count is rejected', () => {
  assert.equal(hasCode(auditDer(bytes('3089010000000000000000')), CODE.DER_VALUE_INVALID), true);
});

test('trailing garbage after the root TLV is rejected', () => {
  const report = auditDer(bytes('050000'));
  assert.equal(hasCode(report, CODE.DER_TRAILING_DATA), true);
  const finding = report.findings.find((item) => item.code === CODE.DER_TRAILING_DATA);
  assert.equal(finding.offset, 2);
});

for (const invalid of [
  ['empty input', ''],
  ['tag only', '05'],
  ['length only', '0501'],
  ['truncated long length', '048201'],
  ['truncated value', '0402aa'],
  ['truncated high tag', '5f'],
  ['truncated high tag continuation', '5f81']
]) {
  test('truncated DER rejected: ' + invalid[0], () => {
    assert.equal(hasCode(auditDer(bytes(invalid[1])), CODE.DER_TRUNCATED) || hasCode(auditDer(bytes(invalid[1])), CODE.DER_TAG_MALFORMED), true);
  });
}

test('primitive SEQUENCE encoding is rejected', () => {
  assert.equal(hasCode(auditDer(bytes('1000')), CODE.DER_UNIVERSAL_ENCODING_INVALID), true);
});

test('constructed INTEGER encoding is rejected', () => {
  assert.equal(hasCode(auditDer(bytes('220101')), CODE.DER_UNIVERSAL_ENCODING_INVALID), true);
});

test('universal EOC tag is rejected', () => {
  assert.equal(hasCode(auditDer(bytes('0000')), CODE.DER_UNIVERSAL_ENCODING_INVALID), true);
});

test('unsupported universal tag is rejected', () => {
  assert.equal(hasCode(auditDer(bytes('0700')), CODE.DER_UNIVERSAL_ENCODING_INVALID), true);
});

test('high-tag form for a low tag number is non-canonical', () => {
  assert.equal(hasCode(auditDer(bytes('5f1e00')), CODE.DER_TAG_ENCODING_NONCANONICAL), true);
});

test('high-tag leading zero digit is non-canonical', () => {
  assert.equal(hasCode(auditDer(bytes('5f801f00')), CODE.DER_TAG_ENCODING_NONCANONICAL), true);
});

test('invalid UTF8String bytes are rejected', () => {
  assert.equal(hasCode(auditDer(bytes('0c01ff')), CODE.DER_VALUE_INVALID), true);
});

test('non-printable PrintableString bytes are rejected', () => {
  assert.equal(hasCode(auditDer(bytes('130101')), CODE.DER_VALUE_INVALID), true);
});

test('non-canonical UTCTime is rejected by the DER layer', () => {
  assert.equal(hasCode(auditDer(bytes('170d3235303130313030303030302b')), CODE.DER_VALUE_INVALID), true);
});

test('non-canonical GeneralizedTime is rejected by the DER layer', () => {
  assert.equal(hasCode(auditDer(bytes('180f32303235303130313030303030302b')), CODE.DER_VALUE_INVALID), true);
});

test('child length crossing its parent boundary is rejected', () => {
  assert.equal(hasCode(auditDer(bytes('3003040201')), CODE.DER_TRUNCATED), true);
});

test('maxDepth budget is enforced', () => {
  const input = nestedSequence(5);
  const report = auditDer(input, { maxDepth: 2, maxNodes: 100 });
  assert.equal(hasCode(report, CODE.DER_DEPTH_EXCEEDED), true);
});

test('maxDepth budget boundary can be configured', () => {
  const input = nestedSequence(3);
  assert.equal(auditDer(input, { maxDepth: 5, maxNodes: 100 }).ok, true);
});

test('maxNodes budget is enforced', () => {
  const input = seq(...Array.from({ length: 10 }, () => nullDer()));
  const report = auditDer(input, { maxNodes: 5 });
  assert.equal(hasCode(report, CODE.DER_NODES_EXCEEDED), true);
});

test('maxNodes exact boundary is accepted', () => {
  const input = seq(...Array.from({ length: 4 }, () => nullDer()));
  assert.equal(auditDer(input, { maxNodes: 5 }).ok, true);
});

test('maxBytes budget is enforced', () => {
  const report = auditDer(bytes('0500'), { maxBytes: 1, maxBlockBytes: 1 });
  assert.equal(hasCode(report, CODE.DER_TOO_LARGE), true);
});

test('ten thousand nested DER elements parse iteratively without stack overflow', () => {
  const input = nestedSequence(10000);
  const parsed = parseDer(input, { maxDepth: 12000, maxNodes: 12000, maxBytes: input.length + 1, maxBlockBytes: input.length + 1 });
  assert.equal(parsed.nodeCount, 10001);
  assert.equal(parsed.maxDepth, 10000);
});

test('deep nesting beyond the default budget fails closed', () => {
  const input = nestedSequence(100);
  const report = auditDer(input);
  assert.equal(report.ok, false);
  assert.equal(hasCode(report, CODE.DER_DEPTH_EXCEEDED), true);
});

test('auditDer reports root metadata for valid input', () => {
  const report = auditDer(bytes('0500'));
  assert.equal(report.ok, true);
  assert.equal(report.nodeCount, 1);
  assert.equal(report.rootTag.tagNumber, 5);
});

test('auditDer is fail-closed for invalid input type', () => {
  const report = auditDer(42);
  assert.equal(report.ok, false);
  assert.equal(hasCode(report, CODE.INVALID_INPUT), true);
});

test('parseDer throws typed errors with offsets', () => {
  assert.throws(() => parseDer(bytes('050000')), (error) => {
    assert.equal(error instanceof PemCageError, true);
    assert.equal(error.code, CODE.DER_TRAILING_DATA);
    assert.equal(error.offset, 2);
    return true;
  });
});

test('validateDer throws typed errors', () => {
  assert.throws(() => validateDer(bytes('3080')), (error) => error instanceof PemCageError && error.code === CODE.DER_INDEFINITE_LENGTH);
});

test('isSafeDer returns boolean fail-closed answers', () => {
  assert.equal(isSafeDer(bytes('0500')), true);
  assert.equal(isSafeDer(bytes('050000')), false);
  assert.equal(isSafeDer(42), false);
});

test('unknown DER option is rejected', () => {
  assert.throws(() => auditDer(bytes('0500'), { noSuchOption: true }), (error) => error instanceof PemCageError && error.code === CODE.INVALID_OPTIONS);
});

test('maxFindings zero fails closed when DER findings exist', () => {
  const report = auditDer(bytes('050000'), { maxFindings: 0 });
  assert.equal(report.ok, false);
  assert.equal(report.truncated, true);
  assert.equal(report.findings.length, 0);
});

test('audit report is deeply frozen', () => {
  const report = auditDer(bytes('0500'));
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.rootTag), true);
});

for (const depth of [1, 2, 8, 32, 64]) {
  test('bounded nested DER depth accepted: ' + depth, () => {
    const input = nestedSequence(depth);
    assert.equal(auditDer(input, { maxDepth: depth + 1, maxNodes: depth + 3 }).ok, true);
  });
}

for (const tagCase of [
  ['application constructed', 0x60],
  ['context constructed', 0xa0],
  ['private primitive', 0xc0],
  ['private constructed', 0xe0]
]) {
  test('non-universal tag class accepted when structurally valid: ' + tagCase[0], () => {
    assert.equal(auditDer(Buffer.from([tagCase[1], 0])).ok, true);
  });
}

test('impossible UTCTime calendar date is rejected', () => {
  assert.equal(hasCode(auditDer(bytes('170d3235303233303030303030305a')), CODE.DER_VALUE_INVALID), true);
});

test('impossible GeneralizedTime calendar date is rejected', () => {
  assert.equal(hasCode(auditDer(bytes('180f32303235303233303030303030305a')), CODE.DER_VALUE_INVALID), true);
});

test('PrintableString alphabet forbids semicolon', () => {
  assert.equal(hasCode(auditDer(bytes('13013b')), CODE.DER_VALUE_INVALID), true);
});

test('PrintableString restricted alphabet accepts punctuation', () => {
  assert.equal(auditDer(bytes('130c412028292b2c2d2e2f3a3d3f')).ok, true);
});

test('NumericString alphabet forbids letters', () => {
  assert.equal(hasCode(auditDer(bytes('120141')), CODE.DER_VALUE_INVALID), true);
});

test('NumericString digits and spaces are accepted', () => {
  assert.equal(auditDer(bytes('12053132203334')).ok, true);
});
