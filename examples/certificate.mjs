import { auditCertificate, isSafeCertificate } from '../src/index.mjs';

const syntheticCertificate = `-----BEGIN CERTIFICATE-----
MIIB9jCCAcCgAwIBAgIBATANBgkqhkiG9w0BAQsFADAaMRgwFgYDVQQDDA9FeGFt
cGxlIFJvb3QgQ0EwHhcNMjUwMTAxMDAwMDAwWhcNMjYwMTAxMDAwMDAwWjAaMRgw
FgYDVQQDDA93d3cuZXhhbXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw
ggEKAoIBAQCAMFV6n8TpEzhdgqfM8RtAZYqv1PkjSG2St9wGK1B1mr/kDjNYfaLH
7BY7YIWqz/QeQ2iNstcBJktwlbrfCS5TeJ3C5xE2W4Clyu8ZPmOIrdL3IUZrkLXa
BClOc5i94gwxVnugxeoUOV6DqM3yHEFmi7DV+iRJbpO43QcsUXabwOUPNFl+o8jt
FzxhhqvQ9R9EaY6z2AInTHGWu+AKL1R5nsPoEjdcgabL8Bo/ZImu0/giR2yRttsF
Kk90mb7jDTJXfKHG6xU6X4SpzvMdQmeMsdYAJUpvlLneCC1Sd5zB5hA1Wn+kye4Y
PWKHrNH2IEVqj7TZAyhNcpe84QswVXqfAgMBAAGjKTAnMAkGA1UdEwQCMAAwGgYD
VR0RBBMwEYIPd3d3LmV4YW1wbGUuY29tMA0GCSqGSIb3DQEBCwUAAyEAAyA9WneU
sc7rCCVCX3yZttPwDSpHZIGeu9j1Ei9MaYY=
-----END CERTIFICATE-----
`;

const now = '2025-06-01T00:00:00Z';
const report = auditCertificate(syntheticCertificate, { now });
console.log('safe', report.ok);
console.log('subject', report.certificate.subject);
console.log('fingerprint', report.fingerprintSha256);
console.log('boolean helper', isSafeCertificate(syntheticCertificate, { now }));
