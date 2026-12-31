/* SPDX-License-Identifier: MPL-2.0 */

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { generate, publicKey, z85Decode, z85Encode } from './src/keys.mjs';

test('Z85 vector from RFC 32', () => {
  const data = Uint8Array.from([0x86, 0x4f, 0xd2, 0x6f, 0xb5, 0x59, 0xf7, 0x5b]);
  assert.equal(z85Encode(data), 'HelloWorld');
  assert.deepEqual(z85Decode('HelloWorld'), data);
  assert.equal(z85Encode(new Uint8Array(4).fill(255)), '%nSc0');
  assert.deepEqual(z85Decode('%nSc0'), new Uint8Array(4).fill(255));
});

test('invalid secret keys', () => {
  for (const text of ['', '1234', '%nSc1'.repeat(8), '"'.repeat(40), '0'.repeat(35), '0'.repeat(45)])
    for (const mechanism of ['CURVE', 'CURVE2'])
      assert.throws(() => publicKey(mechanism, text), text);
});

test('CURVE key pairs from the zmq_curve man page', () => {
  assert.equal(publicKey('CURVE', 'D:)Q[IlAW!ahhC2ac:9*A}h:p?([4%wOTJ%JR%cs'), 'Yne@$w-vo<fVvi]a<NY6T1ed:M$fCG*[IaLV{hID');
  assert.equal(publicKey('CURVE', 'JTKVSB%%)wK0E.X)V>+}o?pNmC{O&4W4b!Ni{Lh6'), 'rq:rM>}U?@Lns47E1%kR.o@n%FcmmsL/@{H8]yf7');
});

test('CURVE2 server key from RFC 56', () => {
  const secret = z85Encode(Uint8Array.from({ length: 32 }, (_, i) => i));
  const hash = createHash('sha256').update(z85Decode(publicKey('CURVE2', secret))).digest('hex');
  assert.equal(hash, 'c9a3565ffde4f72b51661be391ee13e46378d7f06dd5c8bf5af9d2cfb5b8336b');
});

test('generated keys', () => {
  for (const [mechanism, size] of [['CURVE', 40], ['CURVE2', 1520]]) {
    const a = generate(mechanism);
    const b = generate(mechanism);
    assert.equal(a.publicKey.length, size);
    assert.equal(a.secretKey.length, 40);
    assert.notEqual(a.secretKey, b.secretKey);
    assert.equal(publicKey(mechanism, a.secretKey), a.publicKey);
  }
});
