// The MyDos Root CA and the bank's own certificate. Generated fresh at boot (or
// loaded from scripts/gen-pki.sh output) so there are no committed private keys.
// The CA public key is the trust anchor the client ships with [P §16.3].

import crypto from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { bytesToBig, ecdsaKeygen, fromHex, toHex, type RsaPrivateKey } from '@mydos/cryptolab';
import { BANK, rsaPubToHex, signCert, type Cert, type CertBody } from '@mydos/protocol';

const YEAR = 365 * 24 * 3600 * 1000;

function rsaKeyFromNode(priv: crypto.KeyObject): RsaPrivateKey {
  const jwk = priv.export({ format: 'jwk' }) as Record<string, string>;
  const b = (s: string) => bytesToBig(Buffer.from(s, 'base64url'));
  return { n: b(jwk.n), e: b(jwk.e), d: b(jwk.d), p: b(jwk.p), q: b(jwk.q) };
}

export interface Ca {
  priv: RsaPrivateKey;
  pubHex: { n: string; e: string };
  pub: crypto.KeyObject;
}

export function makeCa(): Ca {
  let node: { privateKey: crypto.KeyObject; publicKey: crypto.KeyObject };
  const keyPath = new URL('../../../pki/out/ca.key', import.meta.url);
  if (existsSync(keyPath)) {
    const privateKey = crypto.createPrivateKey(readFileSync(keyPath));
    node = { privateKey, publicKey: crypto.createPublicKey(privateKey) };
  } else {
    node = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  }
  const priv = rsaKeyFromNode(node.privateKey);
  return { priv, pub: node.publicKey, pubHex: rsaPubToHex({ n: priv.n, e: priv.e }) };
}

let serial = 1000;
const nextSerial = () => `MYD-${++serial}`;

/** The bank server's certificate: RSA-2048 subject key, signed by the CA. Used in STS (yB). */
export interface ServerIdentity {
  cert: Cert;
  rsaPriv: RsaPrivateKey;
}

export function makeServerIdentity(ca: Ca): ServerIdentity {
  const node = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaPriv = rsaKeyFromNode(node.privateKey);
  const now = Date.now();
  const body: CertBody = {
    version: 3,
    serial: nextSerial(),
    sigAlg: 'RSA-SHA256',
    issuer: 'CN=MyDos Root CA',
    notBefore: new Date(now - 3600_000).toISOString(),
    notAfter: new Date(now + YEAR).toISOString(),
    subject: `CN=${BANK.name} Bank Server`,
    pubAlg: 'RSA',
    pubKey: rsaPubToHex({ n: rsaPriv.n, e: rsaPriv.e }),
  };
  return { cert: signCert(ca.priv, body), rsaPriv };
}

/** Issue a device certificate (ECDSA P-256 subject key) bound to an account. */
export function issueDeviceCert(
  ca: Ca,
  opts: { subject: string; account: string; devicePubHex: string; notBefore?: number; notAfter?: number },
): Cert {
  const now = Date.now();
  const body: CertBody = {
    version: 3,
    serial: nextSerial(),
    sigAlg: 'RSA-SHA256',
    issuer: 'CN=MyDos Root CA',
    notBefore: new Date(opts.notBefore ?? now - 3600_000).toISOString(),
    notAfter: new Date(opts.notAfter ?? now + YEAR).toISOString(),
    subject: opts.subject,
    account: opts.account,
    pubAlg: 'ECDSA-P256',
    pubKey: opts.devicePubHex,
  };
  return signCert(ca.priv, body);
}

export { ecdsaKeygen, toHex, fromHex };
