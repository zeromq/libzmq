/* SPDX-License-Identifier: MPL-2.0 */

#include "precompiled.hpp"
#include "macros.hpp"

#include "curve2_tools.hpp"

#ifdef ZMQ_HAVE_CURVE2

#include <string.h>

#include "err.hpp"
#include "wire.hpp"

namespace zmq
{
static const char curve2_protocol_name[] =
  "CURVE2_X-Wing_HKDF-SHA256_XSalsa20-Poly1305";

static const size_t public_key_size = crypto_kem_xwing_PUBLICKEYBYTES;
static const size_t secret_key_size = crypto_kem_xwing_SECRETKEYBYTES;
static const size_t ciphertext_size = crypto_kem_xwing_CIPHERTEXTBYTES;
static const size_t secret_size = crypto_kem_xwing_SHAREDSECRETBYTES;
static const size_t mac_size = crypto_secretbox_MACBYTES;

//  Command name and version number
static const uint8_t hello_prefix[] = {5, 'H', 'E', 'L', 'L', 'O', 2, 0};
static const uint8_t welcome_prefix[] = {7, 'W', 'E', 'L', 'C', 'O', 'M', 'E'};

//  Size of everything before the box
static const size_t hello_header_size =
  sizeof hello_prefix + public_key_size + ciphertext_size;
static const size_t welcome_header_size =
  sizeof welcome_prefix + ciphertext_size;

static const char hello_nonce_prefix[] = "CurveZMQHELLO---";
static const char welcome_nonce_prefix[] = "CurveZMQWELCOME-";

static const size_t nonce_prefix_size = 16;

static void make_nonce (uint8_t *nonce_, const char *prefix_)
{
    memcpy (nonce_, prefix_, nonce_prefix_size);
    put_uint64 (nonce_ + nonce_prefix_size, 1);
}

static int encapsulate (uint8_t *ciphertext_,
                        uint8_t *secret_,
                        const uint8_t *public_key_,
                        const uint8_t *seed_)
{
    return seed_ ? crypto_kem_xwing_enc_deterministic (ciphertext_, secret_,
                                                       public_key_, seed_)
                 : crypto_kem_xwing_enc (ciphertext_, secret_, public_key_);
}
}

void zmq::curve2_box (uint8_t *box_,
                      const uint8_t *text_,
                      size_t text_size_,
                      const char *nonce_prefix_,
                      const uint8_t *key_)
{
    uint8_t nonce[crypto_secretbox_NONCEBYTES];
    make_nonce (nonce, nonce_prefix_);
    const int rc = crypto_secretbox_easy (box_, text_, text_size_, nonce, key_);
    zmq_assert (rc == 0);
}

int zmq::curve2_box_open (uint8_t *text_,
                          const uint8_t *box_,
                          size_t box_size_,
                          const char *nonce_prefix_,
                          const uint8_t *key_)
{
    if (box_size_ < mac_size)
        return -1;
    uint8_t nonce[crypto_secretbox_NONCEBYTES];
    make_nonce (nonce, nonce_prefix_);
    return crypto_secretbox_open_easy (text_, box_, box_size_, nonce, key_);
}

int zmq::curve2_public_key (uint8_t *public_key_, const uint8_t *secret_key_)
{
    //  An X-Wing secret key is identical to its seed.
    uint8_t secret_key[secret_key_size];
    const int rc =
      crypto_kem_xwing_seed_keypair (public_key_, secret_key, secret_key_);
    sodium_memzero (secret_key, sizeof secret_key);
    return rc;
}

bool zmq::curve2_is_valid_public_key (const uint8_t *public_key_)
{
    uint8_t ciphertext[ciphertext_size];
    uint8_t secret[secret_size];
    const int rc = crypto_kem_xwing_enc (ciphertext, secret, public_key_);
    sodium_memzero (secret, sizeof secret);
    return rc == 0;
}

//  curve2_key_schedule_t

zmq::curve2_key_schedule_t::curve2_key_schedule_t (const uint8_t *prologue_,
                                                   size_t prologue_size_,
                                                   const uint8_t *server_key_)
{
    crypto_hash_sha256 (
      _hash, reinterpret_cast<const uint8_t *> (curve2_protocol_name),
      sizeof curve2_protocol_name - 1);
    memcpy (_chaining_key, _hash, sizeof _chaining_key);
    mix_hash (prologue_, prologue_size_);
    mix_hash (server_key_, public_key_size);
}

zmq::curve2_key_schedule_t::~curve2_key_schedule_t ()
{
    clear ();
}

void zmq::curve2_key_schedule_t::clear ()
{
    sodium_memzero (_hash, sizeof _hash);
    sodium_memzero (_chaining_key, sizeof _chaining_key);
}

void zmq::curve2_key_schedule_t::mix_hash (const uint8_t *data_, size_t size_)
{
    crypto_hash_sha256_state state;
    crypto_hash_sha256_init (&state);
    crypto_hash_sha256_update (&state, _hash, sizeof _hash);
    crypto_hash_sha256_update (&state, data_, size_);
    crypto_hash_sha256_final (&state, _hash);
}

void zmq::curve2_key_schedule_t::mix_key (const uint8_t *secret_)
{
    //  The chaining key is only used to derive keys, so the salt is derived
    //  with a label of its own.
    static const char label[] = "CHAIN";
    uint8_t salt[sizeof _chaining_key];
    int rc = crypto_kdf_hkdf_sha256_expand (salt, sizeof salt, label,
                                            sizeof label - 1, _chaining_key);
    zmq_assert (rc == 0);
    rc = crypto_kdf_hkdf_sha256_extract (_chaining_key, salt, sizeof salt,
                                         secret_, secret_size);
    zmq_assert (rc == 0);
    sodium_memzero (salt, sizeof salt);
}

void zmq::curve2_key_schedule_t::derive_key (const char *label_,
                                             uint8_t *key_) const
{
    const size_t label_size = strlen (label_);
    char info[16 + sizeof _hash];
    zmq_assert (label_size <= 16);
    memcpy (info, label_, label_size);
    memcpy (info + label_size, _hash, sizeof _hash);
    const int rc =
      crypto_kdf_hkdf_sha256_expand (key_, curve2_session_key_size, info,
                                     label_size + sizeof _hash, _chaining_key);
    zmq_assert (rc == 0);
}

//  curve2_client_handshake_t

zmq::curve2_client_handshake_t::curve2_client_handshake_t (
  const uint8_t *prologue_,
  size_t prologue_size_,
  const uint8_t *server_key_,
  const uint8_t *client_public_,
  const uint8_t *client_secret_) :
    _keys (prologue_, prologue_size_, server_key_),
    _anonymous (client_secret_ == NULL)
{
    memcpy (_server_key, server_key_, sizeof _server_key);
    if (_anonymous) {
        memset (_public_key, 0, sizeof _public_key);
        memset (_secret_key, 0, sizeof _secret_key);
    } else {
        memcpy (_public_key, client_public_, sizeof _public_key);
        memcpy (_secret_key, client_secret_, sizeof _secret_key);
    }
    memset (_transient_secret, 0, sizeof _transient_secret);
}

zmq::curve2_client_handshake_t::~curve2_client_handshake_t ()
{
    clear ();
}

void zmq::curve2_client_handshake_t::clear ()
{
    _keys.clear ();
    sodium_memzero (_secret_key, sizeof _secret_key);
    sodium_memzero (_transient_secret, sizeof _transient_secret);
}

size_t zmq::curve2_client_handshake_t::hello_size () const
{
    return hello_header_size + mac_size + (_anonymous ? 0 : public_key_size);
}

size_t zmq::curve2_client_handshake_t::welcome_size () const
{
    return welcome_header_size + mac_size + (_anonymous ? 0 : ciphertext_size);
}

int zmq::curve2_client_handshake_t::produce_hello (
  uint8_t *hello_,
  const uint8_t *transient_seed_,
  const uint8_t *ciphertext_seed_)
{
    uint8_t *const transient_public = hello_ + sizeof hello_prefix;
    uint8_t *const ciphertext = transient_public + public_key_size;
    uint8_t *const box = hello_ + hello_header_size;

    memcpy (hello_, hello_prefix, sizeof hello_prefix);

    //  Client public transient key C'
    int rc = transient_seed_
               ? crypto_kem_xwing_seed_keypair (
                   transient_public, _transient_secret, transient_seed_)
               : crypto_kem_xwing_keypair (transient_public, _transient_secret);
    if (rc != 0)
        return -1;

    //  Ciphertext for the server permanent key S
    uint8_t secret[secret_size];
    rc = encapsulate (ciphertext, secret, _server_key, ciphertext_seed_);
    if (rc != 0)
        return -1;

    _keys.mix_hash (hello_, hello_header_size);
    _keys.mix_key (secret);
    sodium_memzero (secret, sizeof secret);

    //  Box [C](K-hello), or an empty box
    const size_t text_size = _anonymous ? 0 : public_key_size;
    uint8_t key[curve2_session_key_size];
    _keys.derive_key ("HELLO", key);
    curve2_box (box, _public_key, text_size, hello_nonce_prefix, key);
    sodium_memzero (key, sizeof key);

    _keys.mix_hash (box, text_size + mac_size);
    return 0;
}

int zmq::curve2_client_handshake_t::process_welcome (const uint8_t *welcome_,
                                                     size_t size_,
                                                     uint8_t *session_key_)
{
    const size_t text_size = _anonymous ? 0 : ciphertext_size;
    if (size_ != welcome_size ()
        || memcmp (welcome_, welcome_prefix, sizeof welcome_prefix) != 0)
        return -1;

    const uint8_t *const ciphertext = welcome_ + sizeof welcome_prefix;
    const uint8_t *const box = welcome_ + welcome_header_size;

    uint8_t secret[secret_size];
    int rc = crypto_kem_xwing_dec (secret, ciphertext, _transient_secret);
    if (rc != 0)
        return -1;

    _keys.mix_hash (welcome_, welcome_header_size);
    _keys.mix_key (secret);

    //  Box [ciphertext for C](K-welcome), or an empty box
    uint8_t key[curve2_session_key_size];
    uint8_t client_ciphertext[ciphertext_size];
    _keys.derive_key ("WELCOME", key);
    rc = curve2_box_open (client_ciphertext, box, text_size + mac_size,
                          welcome_nonce_prefix, key);
    sodium_memzero (key, sizeof key);

    if (rc == 0) {
        _keys.mix_hash (box, text_size + mac_size);
        if (_anonymous)
            memset (secret, 0, sizeof secret);
        else
            rc = crypto_kem_xwing_dec (secret, client_ciphertext, _secret_key);
    }
    if (rc == 0) {
        _keys.mix_key (secret);
        _keys.derive_key ("SESSION", session_key_);
    }
    sodium_memzero (secret, sizeof secret);
    clear ();
    return rc == 0 ? 0 : -1;
}

//  curve2_server_handshake_t

zmq::curve2_server_handshake_t::curve2_server_handshake_t (
  const uint8_t *prologue_,
  size_t prologue_size_,
  const uint8_t *public_key_,
  const uint8_t *secret_key_) :
    _keys (prologue_, prologue_size_, public_key_)
{
    memcpy (_secret_key, secret_key_, sizeof _secret_key);
}

zmq::curve2_server_handshake_t::~curve2_server_handshake_t ()
{
    clear ();
}

void zmq::curve2_server_handshake_t::clear ()
{
    _keys.clear ();
    sodium_memzero (_secret_key, sizeof _secret_key);
}

bool zmq::curve2_server_handshake_t::is_valid_hello_size (size_t size_)
{
    return size_ == hello_header_size + mac_size
           || size_ == hello_header_size + mac_size + public_key_size;
}

int zmq::curve2_server_handshake_t::process_hello (
  const uint8_t *hello_,
  size_t size_,
  uint8_t *session_key_,
  const uint8_t *transient_ciphertext_seed_,
  const uint8_t *client_ciphertext_seed_)
{
    const bool anonymous = size_ == hello_header_size + mac_size;
    if (!is_valid_hello_size (size_)
        || memcmp (hello_, hello_prefix, sizeof hello_prefix) != 0)
        return -1;

    const uint8_t *const transient_public = hello_ + sizeof hello_prefix;
    const uint8_t *const ciphertext = transient_public + public_key_size;
    const uint8_t *const hello_box = hello_ + hello_header_size;
    const size_t hello_box_size = size_ - hello_header_size;

    uint8_t secret[secret_size];
    if (crypto_kem_xwing_dec (secret, ciphertext, _secret_key) != 0)
        return -1;

    _keys.mix_hash (hello_, hello_header_size);
    _keys.mix_key (secret);

    //  Box [C](K-hello), or an empty box
    uint8_t key[curve2_session_key_size];
    uint8_t client_key[public_key_size];
    _keys.derive_key ("HELLO", key);
    int rc = curve2_box_open (client_key, hello_box, hello_box_size,
                              hello_nonce_prefix, key);
    if (rc != 0) {
        sodium_memzero (secret, sizeof secret);
        sodium_memzero (key, sizeof key);
        return -1;
    }
    _keys.mix_hash (hello_box, hello_box_size);
    if (!anonymous)
        _client_key.assign (client_key, client_key + public_key_size);

    //  Create the WELCOME command
    const size_t text_size = anonymous ? 0 : ciphertext_size;
    _welcome.resize (welcome_header_size + mac_size + text_size);
    uint8_t *const welcome = &_welcome[0];
    uint8_t *const welcome_box = welcome + welcome_header_size;
    memcpy (welcome, welcome_prefix, sizeof welcome_prefix);

    //  Ciphertext for the client transient key C'
    rc = encapsulate (welcome + sizeof welcome_prefix, secret, transient_public,
                      transient_ciphertext_seed_);
    if (rc == 0) {
        _keys.mix_hash (welcome, welcome_header_size);
        _keys.mix_key (secret);
        _keys.derive_key ("WELCOME", key);

        //  Ciphertext for the client permanent key C
        uint8_t client_ciphertext[ciphertext_size];
        if (anonymous)
            memset (secret, 0, sizeof secret);
        else
            rc = encapsulate (client_ciphertext, secret, client_key,
                              client_ciphertext_seed_);
        if (rc == 0) {
            curve2_box (welcome_box, client_ciphertext, text_size,
                        welcome_nonce_prefix, key);
            _keys.mix_hash (welcome_box, text_size + mac_size);
            _keys.mix_key (secret);
            _keys.derive_key ("SESSION", session_key_);
        }
    }
    sodium_memzero (secret, sizeof secret);
    sodium_memzero (key, sizeof key);
    clear ();
    return rc == 0 ? 0 : -1;
}

//  The handshake uses nonce 1
zmq::curve2_message_sequence_t::curve2_message_sequence_t () : _next_nonce (2)
{
}

bool zmq::curve2_message_sequence_t::is_next (const uint8_t *msg_data_,
                                              size_t msg_size_)
{
    const size_t name_size = sizeof "\x07MESSAGE" - 1;
    if (msg_size_ < name_size + sizeof _next_nonce)
        return true;
    return get_uint64 (msg_data_ + name_size) == _next_nonce++;
}

#endif
