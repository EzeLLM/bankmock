// The MyDos certificate authority [KD s18–20, P §16.3]. A certificate binds an
// identity to a public key; the CA signs C(U) = (ID(U), KpubU, sig_TA(...)).
// The client ships with the CA's public key (the trust anchor) and verifies
// every certificate with ver_TA.

import {
  bytesToBig, ecdsaVerify, fromHex, rsaSignPkcs1, rsaVerifyPkcs1, sha256, toHex, utf8,
  type Bytes, type RsaPrivateKey, type RsaPublicKey,
} from '@mydos/cryptolab';
import type { Cert, CertBody } from './types.ts';

/** Canonical bytes over which a certificate is signed (stable key order). */
export function certTbs(body: CertBody): Bytes {
  const ordered = {
    version: body.version,
    serial: body.serial,
    sigAlg: body.sigAlg,
    issuer: body.issuer,
    notBefore: body.notBefore,
    notAfter: body.notAfter,
    subject: body.subject,
    account: body.account ?? null,
    pubAlg: body.pubAlg,
    pubKey: body.pubKey,
  };
  return utf8(JSON.stringify(ordered));
}

export function signCert(caPriv: RsaPrivateKey, body: CertBody): Cert {
  return { ...body, sig: toHex(rsaSignPkcs1(caPriv, certTbs(body))) };
}

export interface CertVerifyResult {
  ok: boolean;
  reason?: string;
}

/** ver_TA: check the CA signature, the validity period, and the CRL. */
export function verifyCert(caPub: RsaPublicKey, cert: Cert, now: number, crl: string[] = []): CertVerifyResult {
  const { sig, ...body } = cert;
  if (!rsaVerifyPkcs1(caPub, certTbs(body), fromHex(sig))) return { ok: false, reason: 'CA signature invalid' };
  if (now < Date.parse(cert.notBefore)) return { ok: false, reason: 'certificate not yet valid' };
  if (now > Date.parse(cert.notAfter)) return { ok: false, reason: 'certificate expired' };
  if (crl.includes(cert.serial)) return { ok: false, reason: 'certificate revoked (CRL)' };
  return { ok: true };
}

/** Verify a signature made by the certificate's subject (device = ECDSA, bank = RSA). */
export function verifyWithCert(cert: Cert, msg: Bytes, sig: Bytes): boolean {
  if (cert.pubAlg === 'ECDSA-P256') return ecdsaVerify(sig, msg, fromHex(cert.pubKey as string));
  const pk = cert.pubKey as { n: string; e: string };
  return rsaVerifyPkcs1({ n: bytesToBig(fromHex(pk.n)), e: bytesToBig(fromHex(pk.e)) }, msg, sig);
}

export const rsaPubToHex = (pub: RsaPublicKey) => ({ n: toHex(bigIntToBytes(pub.n)), e: toHex(bigIntToBytes(pub.e)) });
export const rsaPubFromHex = (h: { n: string; e: string }): RsaPublicKey => ({ n: bytesToBig(fromHex(h.n)), e: bytesToBig(fromHex(h.e)) });

function bigIntToBytes(n: bigint): Bytes {
  let hex = n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  return fromHex(hex);
}

/** The transcript signed in Station-to-Station: sig over (ownPub ‖ peerPub) [P p.185]. */
export function stsTranscript(ownPub: string, peerPub: string): Bytes {
  return sha256(utf8(`MyDos-STS|${ownPub}|${peerPub}`));
}
