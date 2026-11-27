import { auditPem, parsePem } from '../src/index.mjs';

const publicPem = [
  '-----BEGIN CERTIFICATE-----',
  'BQA=',
  '-----END CERTIFICATE-----',
  ''
].join('\n');

const parsed = parsePem(publicPem);
console.log('blocks', parsed.blockCount);
console.log('label', parsed.blocks[0].label);

const hostilePem = [
  '-----BEGIN RSA PRIVATE KEY-----',
  'AAAA',
  '-----END RSA PRIVATE KEY-----',
  ''
].join('\n');

const report = auditPem(hostilePem);
console.log('private key input safe', report.ok);
console.log('first finding', report.findings[0].code);
