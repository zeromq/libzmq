/* SPDX-License-Identifier: MPL-2.0 */

import { generate } from './keys.mjs';

const $ = (id) => document.getElementById(id);
const mechanism = () => document.querySelector('input[name=mechanism]:checked').value;

//  This is not a password field, since a browser may offer to save its value, and
//  then store the secret key in the cloud.
function showSecret(visible) {
  $('secret').classList.toggle('masked', !visible);
  $('show').textContent = visible ? 'Hide' : 'Show';
}

function clear() {
  $('public').value = '';
  $('secret').value = '';
  $('status').textContent = '';
  showSecret(false);
  update();
}

function update() {
  $('copy-public').disabled = !$('public').value;
  $('copy-secret').disabled = !$('secret').value;
}

async function copy(id, name) {
  try {
    await navigator.clipboard.writeText($(id).value);
    $('status').textContent = `${name} copied.`;
  } catch {
    if (id === 'secret') showSecret(true);
    $(id).focus();
    $(id).select();
    $('status').textContent = 'Could not copy. The key is selected, so you can copy it yourself.';
  }
}

$('generate').addEventListener('click', () => {
  clear();
  try {
    const keys = generate(mechanism());
    $('public').value = keys.publicKey;
    $('secret').value = keys.secretKey;
    $('status').textContent = `New ${mechanism()} key pair generated.`;
  } catch {
    $('status').textContent = 'This browser cannot generate keys securely.';
  }
  update();
});

//  A secret key must not be used for both mechanisms
for (const input of document.querySelectorAll('input[name=mechanism]'))
  input.addEventListener('change', clear);
$('show').addEventListener('click', () => showSecret($('secret').classList.contains('masked')));
$('clear').addEventListener('click', clear);
$('copy-public').addEventListener('click', () => copy('public', 'Public key'));
$('copy-secret').addEventListener('click', () => copy('secret', 'Secret key'));
clear();
