/* SPDX-License-Identifier: MPL-2.0 */

import { x25519 } from '@noble/curves/ed25519.js';
//  This is X-Wing
import { ml_kem768_x25519 as XWing } from '@noble/post-quantum/hybrid.js';

//  Z85, see https://rfc.zeromq.org/spec/32/
const ALPHABET =
  '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ' +
  '.-:+=^!/*?&<>()[]{}@%$#';

export function z85Encode(data) {
  if (data.length % 4 !== 0) throw new Error('size must be a multiple of 4');
  let text = '';
  for (let i = 0; i < data.length; i += 4) {
    let value = data[i] * 2 ** 24 + data[i + 1] * 2 ** 16 + data[i + 2] * 2 ** 8 + data[i + 3];
    let group = '';
    for (let j = 0; j < 5; j++) {
      group = ALPHABET[value % 85] + group;
      value = Math.floor(value / 85);
    }
    text += group;
  }
  return text;
}

export function z85Decode(text) {
  if (text.length % 5 !== 0) throw new Error('size must be a multiple of 5');
  const data = new Uint8Array((text.length / 5) * 4);
  for (let i = 0, pos = 0; i < text.length; i += 5) {
    let value = 0;
    for (let j = 0; j < 5; j++) {
      const digit = ALPHABET.indexOf(text[i + j]);
      if (digit < 0) throw new Error('invalid character');
      value = value * 85 + digit;
    }
    if (value > 0xffffffff) throw new Error('invalid group');
    for (let shift = 24; shift >= 0; shift -= 8) data[pos++] = (value >>> shift) & 0xff;
  }
  return data;
}

//  Both mechanisms have a secret key of 32 random octets, from which the public
//  key is calculated.
const SECRET_KEY_SIZE = 32;
const mechanisms = {
  CURVE2: (secretKey) => XWing.keygen(secretKey).publicKey,
  CURVE: (secretKey) => x25519.getPublicKey(secretKey),
};

export function publicKey(mechanism, secretText) {
  const secretKey = z85Decode(secretText);
  if (secretKey.length !== SECRET_KEY_SIZE) throw new Error('invalid size');
  return z85Encode(mechanisms[mechanism](secretKey));
}

export function generate(mechanism) {
  //  This throws if there is no secure random number generator
  const secretKey = globalThis.crypto.getRandomValues(new Uint8Array(SECRET_KEY_SIZE));
  const secretText = z85Encode(secretKey);
  secretKey.fill(0);
  return { publicKey: publicKey(mechanism, secretText), secretKey: secretText };
}
