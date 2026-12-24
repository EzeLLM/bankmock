import { test } from 'node:test';
import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import {
  aes, analysis, bigToBytes, bytesToBig, cbcDecrypt, cbcEncrypt, crc32, ctrXor, des, desFastEncrypt, DH_GROUPS, Lcg, dhKeygen, dhShared,
  ecbDecrypt, ecbEncrypt, ecdsaKeygen, ecdsaSign, ecdsaVerify, fromHex, hmac, isProbablePrime, md5, modPow, rsaDecryptPkcs1,
  rsaEncryptPkcs1, rsaFromPrimes, rsaKeygen, rsaSignPkcs1, rsaTextbookDecrypt, rsaTextbookEncrypt, rsaVerifyPkcs1, sbox, sha1,
  sha256, shiftCipher, toHex, tripleDes, truncatedSha256, utf8, vigenereAlpha, vigenerePrintable, type SqMulStep,
} from '../src/index.ts';

test('DES: FIPS 46 worked example and the notes\' S-box example', () => {
  const d = des(fromHex('133457799BBCDFF1'));
  assert.equal(toHex(d.encryptBlock(fromHex('0123456789ABCDEF'))), '85e813540f0ab405');
  assert.equal(toHex(d.decryptBlock(fromHex('85E813540F0AB405'))), '0123456789abcdef');
  assert.equal(sbox(0, 0b100101), 8); // [P p.45] S1(100101) = 8
});

test('3DES-EDE with K1 = K2 equals single DES [C1 s52]', () => {
  const k = fromHex('133457799BBCDFF1');
  const t = tripleDes(fromHex('133457799BBCDFF1133457799BBCDFF1'));
  assert.equal(toHex(t.encryptBlock(fromHex('0123456789ABCDEF'))), toHex(des(k).encryptBlock(fromHex('0123456789ABCDEF'))));
  const k3 = nodeCrypto.randomBytes(24);
  const pt = nodeCrypto.randomBytes(8);
  const c = nodeCrypto.createCipheriv('des-ede3-ecb', k3, null).setAutoPadding(false);
  assert.equal(toHex(tripleDes(k3).encryptBlock(pt)), Buffer.concat([c.update(pt), c.final()]).toString('hex'));
});

test('AES FIPS-197 vector and modes match OpenSSL', () => {
  const a = aes(fromHex('000102030405060708090a0b0c0d0e0f'));
  assert.equal(toHex(a.encryptBlock(fromHex('00112233445566778899aabbccddeeff'))), '69c4e0d86a7b0430d8cdb78070b4c55a');
  for (let len = 0; len < 70; len += 7) {
    const k = nodeCrypto.randomBytes(16);
    const iv = nodeCrypto.randomBytes(16);
    const pt = nodeCrypto.randomBytes(len);
    const ref = (alg: string, ivv: Buffer | null) => {
      const c = nodeCrypto.createCipheriv(alg, k, ivv);
      return Buffer.concat([c.update(pt), c.final()]).toString('hex');
    };
    assert.equal(toHex(cbcEncrypt(aes(k), iv, pt)), ref('aes-128-cbc', iv));
    assert.equal(toHex(ecbEncrypt(aes(k), pt)), ref('aes-128-ecb', null));
    assert.equal(toHex(cbcDecrypt(aes(k), iv, cbcEncrypt(aes(k), iv, pt))), toHex(pt));
    assert.equal(toHex(ecbDecrypt(aes(k), ecbEncrypt(aes(k), pt))), toHex(pt));
    const nonce = nodeCrypto.randomBytes(12);
    assert.equal(toHex(ctrXor(aes(k), nonce, pt)), ref('aes-128-ctr', Buffer.concat([nonce, Buffer.alloc(4)])));
  }
});

test('ECB leaks equal blocks [C1 s39]', () => {
  const ct = ecbEncrypt(aes(new Uint8Array(16)), new Uint8Array(32), { noPadding: true });
  assert.equal(toHex(ct.slice(0, 16)), toHex(ct.slice(16, 32)));
});

test('fast DES path agrees with the readable implementation', () => {
  for (let i = 0; i < 200; i++) {
    const k = nodeCrypto.randomBytes(8);
    const p = nodeCrypto.randomBytes(8);
    const [h, l] = desFastEncrypt(k.readUInt32BE(0), k.readUInt32BE(4), p.readUInt32BE(0), p.readUInt32BE(4));
    assert.equal(h.toString(16).padStart(8, '0') + l.toString(16).padStart(8, '0'), toHex(des(k).encryptBlock(p)));
  }
});

test('hashes and HMAC (RFC 4231 case 2, RFC 2104 MD5 case)', () => {
  assert.equal(toHex(sha256(utf8('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(toHex(sha1(utf8('abc'))), 'a9993e364706816aba3e25717850c26c9cd0d89d');
  assert.equal(toHex(md5(utf8('abc'))), '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(
    toHex(hmac(sha256, utf8('Jefe'), utf8('what do ya want for nothing?'))),
    '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
  );
  assert.equal(toHex(hmac(md5, utf8('Jefe'), utf8('what do ya want for nothing?'))), '750c783e6ab0b503eaa86e310a5db738');
  const longKey = nodeCrypto.randomBytes(100);
  assert.equal(toHex(hmac(sha256, longKey, utf8('x'))), nodeCrypto.createHmac('sha256', longKey).update('x').digest('hex'));
  assert.equal(toHex(crc32(utf8('123456789'))), 'cbf43926');
  assert.equal(truncatedSha256(32)(utf8('abc')).length, 4);
});

test('RSA: the notes\' worked examples', () => {
  // [P §7] p=3, q=11, b=3 → a=7; x=4 → y=31 → x=4
  const k1 = rsaFromPrimes(3n, 11n, 3n);
  assert.equal(k1.d, 7n);
  assert.equal(rsaTextbookEncrypt(k1, 4n), 31n);
  assert.equal(rsaTextbookDecrypt(k1, 31n), 4n);
  // [C2 s15] p=17, q=11, e=7 → d=23; M=88 → C=11
  const k2 = rsaFromPrimes(17n, 11n, 7n);
  assert.equal(k2.d, 23n);
  assert.equal(rsaTextbookEncrypt(k2, 88n), 11n);
  assert.equal(rsaTextbookDecrypt(k2, 11n), 88n);
  // square-and-multiply trace for x^13, 13 = 1101₂ [P p.103]
  const trace: SqMulStep[] = [];
  modPow(2n, 13n, 1000n, trace);
  assert.deepEqual(trace.map((s) => s.op), ['SQ+MUL', 'SQ+MUL', 'SQ', 'SQ+MUL']);
});

test('RSA PKCS#1 v1.5 signatures interoperate with OpenSSL', () => {
  const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = privateKey.export({ format: 'jwk' });
  const b = (s: string) => bytesToBig(Buffer.from(s, 'base64url'));
  const priv = { n: b(jwk.n!), e: b(jwk.e!), d: b(jwk.d!) };
  const msg = utf8('transfer 500 EC to Bob');
  const sig = rsaSignPkcs1(priv, msg);
  assert.ok(nodeCrypto.verify('sha256', msg, publicKey, sig));
  assert.ok(rsaVerifyPkcs1(priv, msg, sig));
  assert.ok(!rsaVerifyPkcs1(priv, utf8('transfer 900 EC to Bob'), sig));
  const ct = rsaEncryptPkcs1(priv, utf8('session key'));
  assert.equal(new TextDecoder().decode(rsaDecryptPkcs1(priv, ct)), 'session key');
  assert.equal(bytesToBig(bigToBytes(priv.n)), priv.n);
});

test('Miller–Rabin and pure-JS RSA keygen', () => {
  assert.ok(isProbablePrime(2n ** 127n - 1n));
  assert.ok(!isProbablePrime(561n)); // Carmichael number
  const k = rsaKeygen(256);
  assert.equal(rsaTextbookDecrypt(k, rsaTextbookEncrypt(k, 123456789n)), 123456789n);
});

test('Diffie–Hellman: toy tables and group 14 vs node:crypto', () => {
  // [P §8.2] powers of α = 2 in Z11* visit all 10 elements
  const seen = new Set<bigint>();
  for (let i = 1n; i <= 10n; i++) seen.add(modPow(2n, i, 11n));
  assert.equal(seen.size, 10);
  // q = 19, α = 10 is a primitive root (order 18)
  for (let i = 1n; i < 18n; i++) assert.notEqual(modPow(10n, i, 19n), 1n);
  // Paar's "2^x mod 127 ≡ 31" has no solution: 2 has order 7 mod 127
  assert.equal(modPow(2n, 7n, 127n), 1n);
  for (const id of ['toy19', 'weak40', 'smooth119', 'modp14'] as const) {
    const g = DH_GROUPS[id];
    const a = dhKeygen(g);
    const b = dhKeygen(g);
    assert.equal(dhShared(g, a.x, b.y), dhShared(g, b.x, a.y));
  }
  const ref = nodeCrypto.getDiffieHellman('modp14');
  assert.equal(BigInt('0x' + ref.getPrime('hex')), DH_GROUPS.modp14.p);
  ref.generateKeys();
  const mine = dhKeygen(DH_GROUPS.modp14);
  const refSecret = BigInt('0x' + ref.computeSecret(Buffer.from(bigToBytes(mine.y))).toString('hex'));
  assert.equal(dhShared(DH_GROUPS.modp14, mine.x, BigInt('0x' + ref.getPublicKey('hex'))), refSecret);
});

test('weak DH groups fall to BSGS / Pohlig–Hellman [P p.119]', () => {
  const w = DH_GROUPS.weak40;
  const a = dhKeygen(w);
  const x = analysis.bsgs(w.g, a.y, w.p, w.order);
  assert.ok(x !== null && modPow(w.g, x, w.p) === a.y);
  const s = DH_GROUPS.smooth119;
  const b = dhKeygen(s);
  const xs = analysis.pohligHellman(s.g, b.y, s.p, s.order, s.orderFactors!);
  assert.ok(xs !== null && modPow(s.g, xs, s.p) === b.y);
});

test('Pollard rho factors a weak 96-bit RSA modulus', () => {
  const k = rsaKeygen(96);
  const f = analysis.pollardRho(k.n);
  assert.ok(f !== null && (f === k.p || f === k.q));
});

test('classical ciphers: notes\' examples and the L1 crib attack', () => {
  assert.equal(shiftCipher('ATTACK', 17), 'RKKRTB');
  assert.equal(vigenereAlpha('wearediscoveredsaveyourself', 'deceptive').toUpperCase(), 'ZICVTWQNGRZGVTWAVZHCQYGLMGJ');
  const pt = '{"op":"transfer","to":"bob","amount":"500.00","memo":"rent"}';
  const ct = vigenerePrintable(pt, 'deceptive');
  assert.equal(vigenerePrintable(ct, 'deceptive', true), pt);
  assert.equal(analysis.vigenereCrib(ct, '{"op":"transfer","'), 'deceptive');
});

test('DES reduced-keyspace brute force finds the key', () => {
  const secret = analysis.desKeyWithIndex(fromHex('4d79446f73212121'), 0xabcd, 16);
  const pt = utf8('MYDOS-BK');
  const r = analysis.desBruteForce(fromHex('4d79446f73212121'), 16, pt, des(secret).encryptBlock(pt));
  assert.ok(r.key);
  assert.equal(toHex(des(r.key!).encryptBlock(pt)), toHex(des(secret).encryptBlock(pt)));
});

test('malleability: CBC IV flip and CTR bit flip change plaintext without the key', () => {
  const k = nodeCrypto.randomBytes(16);
  const iv = nodeCrypto.randomBytes(16);
  const pt = utf8('to:alice........amount:0000100..');
  const ct = cbcEncrypt(aes(k), iv, pt, { noPadding: true });
  const iv2 = analysis.cbcFlipIv(iv, pt.slice(0, 16), utf8('to:oscar........'));
  assert.equal(new TextDecoder().decode(cbcDecrypt(aes(k), iv2, ct, { noPadding: true })).slice(0, 16), 'to:oscar........');
  const n = nodeCrypto.randomBytes(12);
  const c2 = ctrXor(aes(k), n, pt);
  const f = analysis.streamFlip(c2, 23, utf8('0000100'), utf8('9000100'));
  assert.equal(new TextDecoder().decode(ctrXor(aes(k), n, f)).slice(23, 30), '9000100');
});

test('birthday attack on a 32-bit hash needs ~2^16 tries', () => {
  const choices: [string, string][] = Array.from({ length: 22 }, (_, i) => [i % 2 ? ' ' : ',', i % 2 ? '  ' : ', ']);
  const r = analysis.birthdayCollision(
    truncatedSha256(32),
    (i) => 'Pay Alice 10 EC' + analysis.messageVariants(choices)(i),
    (i) => 'Pay Oscar 10000000 EC' + analysis.messageVariants(choices)(i),
  );
  assert.ok(r);
  assert.equal(toHex(truncatedSha256(32)(utf8(r!.harmless))), toHex(truncatedSha256(32)(utf8(r!.fraudulent))));
  assert.ok(r!.tries < 1 << 20);
});

test('LCG tokens are predictable; ECDSA works', () => {
  const server = new Lcg(Date.now());
  const observed = server.token();
  assert.equal(analysis.lcgPredictNextToken(observed), server.token());
  const kp = ecdsaKeygen();
  const sig = ecdsaSign(utf8('hello'), kp.secretKey);
  assert.ok(ecdsaVerify(sig, utf8('hello'), kp.publicKey));
  assert.ok(!ecdsaVerify(sig, utf8('hellp'), kp.publicKey));
});
