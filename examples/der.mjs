import { auditDer, parseDer } from '../src/index.mjs';

const validNull = Uint8Array.from([0x05, 0x00]);
const parsed = parseDer(validNull);
console.log('root tag', parsed.root.tagNumber);
console.log('node count', parsed.nodeCount);

const trailingGarbage = Uint8Array.from([0x05, 0x00, 0x00]);
const report = auditDer(trailingGarbage);
console.log('trailing garbage safe', report.ok);
console.log('first finding', report.findings[0].code);

const deeplyNested = Uint8Array.from([0x30, 0x03, 0x30, 0x01, 0x05]);
const nestedReport = auditDer(deeplyNested);
console.log('nested input safe', nestedReport.ok);
console.log('nested finding', nestedReport.findings[0].code);
