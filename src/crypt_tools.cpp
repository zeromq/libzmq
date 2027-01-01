/* SPDX-License-Identifier: MPL-2.0 */

#include "precompiled.hpp"
#include "macros.hpp"

#include "crypt_tools.hpp"

#ifdef ZMQ_HAVE_CRYPT

#include <ctype.h>
#include <string.h>

#include "err.hpp"
#include "msg.hpp"
#include "wire.hpp"

namespace zmq
{
const char crypt_suite_name[] = "XWING-KEY";

static const size_t public_key_size = crypto_kem_xwing_PUBLICKEYBYTES;
static const size_t secret_key_size = crypto_kem_xwing_SECRETKEYBYTES;
static const size_t ciphertext_size = crypto_kem_xwing_CIPHERTEXTBYTES;
static const size_t secret_size = crypto_kem_xwing_SHAREDSECRETBYTES;
static const size_t mac_size = crypto_secretbox_MACBYTES;

//  The size of a command name and the octet before it
static const size_t hello_name_size = 6;
static const size_t welcome_name_size = 8;
static const size_t message_name_size = 8;

//  Size of everything before the box
static const size_t hello_header_size =
  hello_name_size + public_key_size + ciphertext_size;
static const size_t welcome_header_size = welcome_name_size + ciphertext_size;

//  The nonce is the name of the command, padded to this size, and the number
static const size_t nonce_name_size = 16;

static void
make_nonce (uint8_t *nonce_, const char *command_name_, uint64_t number_)
{
    const size_t size = strlen (command_name_);
    zmq_assert (size <= nonce_name_size);
    memset (nonce_, 0, nonce_name_size);
    memcpy (nonce_, command_name_, size);
    put_uint64 (nonce_ + nonce_name_size, number_);
}

static uint8_t *put_name (uint8_t *data_, const char *name_)
{
    const size_t size = strlen (name_);
    *data_ = static_cast<uint8_t> (size);
    memcpy (data_ + 1, name_, size);
    return data_ + 1 + size;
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

//  H = SHA-256 (H || data)
static void mix_hash (uint8_t *hash_, const uint8_t *data_, size_t size_)
{
    crypto_hash_sha256_state state;
    crypto_hash_sha256_init (&state);
    crypto_hash_sha256_update (&state, hash_, crypt_hash_size);
    crypto_hash_sha256_update (&state, data_, size_);
    crypto_hash_sha256_final (&state, hash_);
}

//  Creates a command with a single property
static std::vector<uint8_t>
make_command (const char *name_, const char *property_, const char *value_)
{
    const size_t value_size = strlen (value_);
    std::vector<uint8_t> command (1 + strlen (name_) + 1 + strlen (property_)
                                  + 4 + value_size);
    uint8_t *ptr = put_name (&command[0], name_);
    ptr = put_name (ptr, property_);
    put_uint32 (ptr, static_cast<uint32_t> (value_size));
    memcpy (ptr + 4, value_, value_size);
    return command;
}

//  Reads the property of an OFFER or SELECT command. Returns false if the
//  command is malformed.
static bool read_negotiation_command (std::string *value_,
                                      const uint8_t *command_,
                                      size_t size_,
                                      const char *name_,
                                      const char *property_)
{
    const size_t name_size = 1 + strlen (name_);
    if (size_ > crypt_max_negotiation_command_size
        || !crypt_is_command (command_, size_, name_))
        return false;

    crypt_metadata_t metadata;
    if (!metadata.parse (command_ + name_size, size_ - name_size))
        return false;
    const std::string *const value = metadata.find (property_);
    if (!value)
        return false;
    *value_ = *value;
    return true;
}
}

void zmq::crypt_box (uint8_t *box_,
                     const uint8_t *text_,
                     size_t text_size_,
                     const uint8_t *key_,
                     const char *command_name_,
                     uint64_t number_)
{
    uint8_t nonce[crypto_secretbox_NONCEBYTES];
    make_nonce (nonce, command_name_, number_);
    const int rc = crypto_secretbox_easy (box_, text_, text_size_, nonce, key_);
    zmq_assert (rc == 0);
}

int zmq::crypt_box_open (uint8_t *text_,
                         const uint8_t *box_,
                         size_t box_size_,
                         const uint8_t *key_,
                         const char *command_name_,
                         uint64_t number_)
{
    if (box_size_ < mac_size)
        return -1;
    uint8_t nonce[crypto_secretbox_NONCEBYTES];
    make_nonce (nonce, command_name_, number_);
    return crypto_secretbox_open_easy (text_, box_, box_size_, nonce, key_);
}

bool zmq::crypt_is_command (const uint8_t *data_,
                            size_t size_,
                            const char *name_)
{
    const size_t name_size = strlen (name_);
    return size_ >= 1 + name_size && data_[0] == name_size
           && memcmp (data_ + 1, name_, name_size) == 0;
}

//  crypt_metadata_t

bool zmq::crypt_metadata_t::parse (const uint8_t *data_, size_t size_)
{
    _properties.clear ();
    while (size_ > 0) {
        const size_t name_size = data_[0];
        if (name_size == 0 || size_ < 1 + name_size + 4)
            return false;

        std::string name;
        for (size_t i = 1; i <= name_size; ++i) {
            const unsigned char c = data_[i];
            if (c > 127 || (!isalnum (c) && (c == 0 || !strchr ("-_.+", c))))
                return false;
            name += static_cast<char> (tolower (c));
        }
        data_ += 1 + name_size;
        size_ -= 1 + name_size;

        const size_t value_size = get_uint32 (data_);
        data_ += 4;
        size_ -= 4;
        if (value_size > size_)
            return false;

        const std::string value (reinterpret_cast<const char *> (data_),
                                 value_size);
        if (!_properties.insert (std::make_pair (name, value)).second)
            return false;
        data_ += value_size;
        size_ -= value_size;
    }
    return true;
}

const std::string *zmq::crypt_metadata_t::find (const char *name_) const
{
    const std::map<std::string, std::string>::const_iterator it =
      _properties.find (name_);
    return it == _properties.end () ? NULL : &it->second;
}

//  Negotiation

std::vector<uint8_t> zmq::crypt_make_offer ()
{
    return make_command ("OFFER", "Suites", crypt_suite_name);
}

std::vector<uint8_t> zmq::crypt_make_select ()
{
    return make_command ("SELECT", "Suite", crypt_suite_name);
}

zmq::crypt_negotiation_result_t zmq::crypt_check_offer (const uint8_t *offer_,
                                                        size_t size_)
{
    std::string suites;
    if (!read_negotiation_command (&suites, offer_, size_, "OFFER", "suites"))
        return crypt_negotiation_malformed;

    //  The names are separated by commas, we ignore those that we do not know.
    const std::string name = std::string (",") + crypt_suite_name + ",";
    return ("," + suites + ",").find (name) != std::string::npos
             ? crypt_negotiation_ok
             : crypt_negotiation_no_suite;
}

zmq::crypt_negotiation_result_t zmq::crypt_check_select (const uint8_t *select_,
                                                         size_t size_)
{
    std::string suite;
    if (!read_negotiation_command (&suite, select_, size_, "SELECT", "suite"))
        return crypt_negotiation_malformed;
    return suite == crypt_suite_name ? crypt_negotiation_ok
                                     : crypt_negotiation_no_suite;
}

void zmq::crypt_transcript_hash (uint8_t *hash_,
                                 const uint8_t *prologue_,
                                 size_t prologue_size_,
                                 const uint8_t *offer_,
                                 size_t offer_size_,
                                 const uint8_t *select_,
                                 size_t select_size_)
{
    const std::string name = std::string ("CRYPT ") + crypt_suite_name;
    crypto_hash_sha256 (hash_, reinterpret_cast<const uint8_t *> (name.data ()),
                        name.size ());
    mix_hash (hash_, prologue_, prologue_size_);
    mix_hash (hash_, offer_, offer_size_);
    mix_hash (hash_, select_, select_size_);
}

//  The XWING-KEY suite

int zmq::crypt_public_key (uint8_t *public_key_, const uint8_t *secret_key_)
{
    //  An X-Wing secret key is identical to its seed.
    uint8_t secret_key[secret_key_size];
    const int rc =
      crypto_kem_xwing_seed_keypair (public_key_, secret_key, secret_key_);
    sodium_memzero (secret_key, sizeof secret_key);
    return rc;
}

bool zmq::crypt_is_valid_public_key (const uint8_t *public_key_)
{
    uint8_t ciphertext[ciphertext_size];
    uint8_t secret[secret_size];
    const int rc = crypto_kem_xwing_enc (ciphertext, secret, public_key_);
    sodium_memzero (secret, sizeof secret);
    return rc == 0;
}

//  crypt_session_keys_t

zmq::crypt_session_keys_t::crypt_session_keys_t ()
{
    memset (client, 0, sizeof client);
    memset (server, 0, sizeof server);
}

zmq::crypt_session_keys_t::~crypt_session_keys_t ()
{
    sodium_memzero (client, sizeof client);
    sodium_memzero (server, sizeof server);
}

//  crypt_key_schedule_t

zmq::crypt_key_schedule_t::crypt_key_schedule_t ()
{
    clear ();
}

zmq::crypt_key_schedule_t::~crypt_key_schedule_t ()
{
    clear ();
}

void zmq::crypt_key_schedule_t::clear ()
{
    sodium_memzero (_hash, sizeof _hash);
    sodium_memzero (_chaining_key, sizeof _chaining_key);
}

void zmq::crypt_key_schedule_t::begin (const uint8_t *hash_)
{
    memcpy (_hash, hash_, sizeof _hash);
    memcpy (_chaining_key, hash_, sizeof _chaining_key);
}

void zmq::crypt_key_schedule_t::mix_hash (const uint8_t *data_, size_t size_)
{
    zmq::mix_hash (_hash, data_, size_);
}

void zmq::crypt_key_schedule_t::mix_key (const uint8_t *secret_)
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

void zmq::crypt_key_schedule_t::derive_key (const char *label_,
                                            uint8_t *key_) const
{
    const size_t label_size = strlen (label_);
    char info[16 + sizeof _hash];
    zmq_assert (label_size <= 16);
    memcpy (info, label_, label_size);
    memcpy (info + label_size, _hash, sizeof _hash);
    const int rc =
      crypto_kdf_hkdf_sha256_expand (key_, crypt_session_key_size, info,
                                     label_size + sizeof _hash, _chaining_key);
    zmq_assert (rc == 0);
}

//  crypt_client_handshake_t

zmq::crypt_client_handshake_t::crypt_client_handshake_t (
  const uint8_t *server_key_,
  const uint8_t *client_public_,
  const uint8_t *client_secret_) :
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

zmq::crypt_client_handshake_t::~crypt_client_handshake_t ()
{
    clear ();
}

void zmq::crypt_client_handshake_t::clear ()
{
    _keys.clear ();
    sodium_memzero (_secret_key, sizeof _secret_key);
    sodium_memzero (_transient_secret, sizeof _transient_secret);
}

size_t zmq::crypt_client_handshake_t::hello_size () const
{
    return hello_header_size + mac_size + (_anonymous ? 0 : public_key_size);
}

size_t zmq::crypt_client_handshake_t::welcome_size () const
{
    return welcome_header_size + mac_size + (_anonymous ? 0 : ciphertext_size);
}

int zmq::crypt_client_handshake_t::produce_hello (
  const uint8_t *hash_,
  uint8_t *hello_,
  const uint8_t *transient_seed_,
  const uint8_t *ciphertext_seed_)
{
    uint8_t *const transient_public = put_name (hello_, "HELLO");
    uint8_t *const ciphertext = transient_public + public_key_size;
    uint8_t *const box = hello_ + hello_header_size;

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

    _keys.begin (hash_);
    _keys.mix_hash (_server_key, sizeof _server_key);
    _keys.mix_hash (hello_, hello_header_size);
    _keys.mix_key (secret);
    sodium_memzero (secret, sizeof secret);

    //  Box [C](K-hello), or an empty box
    const size_t text_size = _anonymous ? 0 : public_key_size;
    uint8_t key[crypt_session_key_size];
    _keys.derive_key ("HELLO", key);
    crypt_box (box, _public_key, text_size, key, "HELLO", 0);
    sodium_memzero (key, sizeof key);

    _keys.mix_hash (box, text_size + mac_size);
    return 0;
}

int zmq::crypt_client_handshake_t::process_welcome (
  const uint8_t *welcome_, size_t size_, crypt_session_keys_t *session_keys_)
{
    const size_t text_size = _anonymous ? 0 : ciphertext_size;
    if (size_ != welcome_size ()
        || !crypt_is_command (welcome_, size_, "WELCOME"))
        return -1;

    const uint8_t *const ciphertext = welcome_ + welcome_name_size;
    const uint8_t *const box = welcome_ + welcome_header_size;

    uint8_t secret[secret_size];
    int rc = crypto_kem_xwing_dec (secret, ciphertext, _transient_secret);
    if (rc != 0)
        return -1;

    _keys.mix_hash (welcome_, welcome_header_size);
    _keys.mix_key (secret);

    //  Box [ciphertext for C](K-welcome), or an empty box
    uint8_t key[crypt_session_key_size];
    uint8_t client_ciphertext[ciphertext_size];
    _keys.derive_key ("WELCOME", key);
    rc = crypt_box_open (client_ciphertext, box, text_size + mac_size, key,
                         "WELCOME", 0);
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
        _keys.derive_key ("CLIENT", session_keys_->client);
        _keys.derive_key ("SERVER", session_keys_->server);
    }
    sodium_memzero (secret, sizeof secret);
    clear ();
    return rc == 0 ? 0 : -1;
}

//  crypt_server_handshake_t

zmq::crypt_server_handshake_t::crypt_server_handshake_t (
  const uint8_t *public_key_, const uint8_t *secret_key_)
{
    memcpy (_public_key, public_key_, sizeof _public_key);
    memcpy (_secret_key, secret_key_, sizeof _secret_key);
}

zmq::crypt_server_handshake_t::~crypt_server_handshake_t ()
{
    clear ();
}

void zmq::crypt_server_handshake_t::clear ()
{
    _keys.clear ();
    sodium_memzero (_secret_key, sizeof _secret_key);
}

bool zmq::crypt_server_handshake_t::is_valid_hello_size (size_t size_)
{
    return size_ == hello_header_size + mac_size
           || size_ == hello_header_size + mac_size + public_key_size;
}

int zmq::crypt_server_handshake_t::process_hello (
  const uint8_t *hash_,
  const uint8_t *hello_,
  size_t size_,
  crypt_session_keys_t *session_keys_,
  const uint8_t *transient_ciphertext_seed_,
  const uint8_t *client_ciphertext_seed_)
{
    const bool anonymous = size_ == hello_header_size + mac_size;
    if (!is_valid_hello_size (size_)
        || !crypt_is_command (hello_, size_, "HELLO"))
        return -1;

    const uint8_t *const transient_public = hello_ + hello_name_size;
    const uint8_t *const ciphertext = transient_public + public_key_size;
    const uint8_t *const hello_box = hello_ + hello_header_size;
    const size_t hello_box_size = size_ - hello_header_size;

    uint8_t secret[secret_size];
    if (crypto_kem_xwing_dec (secret, ciphertext, _secret_key) != 0)
        return -1;

    _keys.begin (hash_);
    _keys.mix_hash (_public_key, sizeof _public_key);
    _keys.mix_hash (hello_, hello_header_size);
    _keys.mix_key (secret);

    //  Box [C](K-hello), or an empty box
    uint8_t key[crypt_session_key_size];
    uint8_t client_key[public_key_size];
    _keys.derive_key ("HELLO", key);
    int rc =
      crypt_box_open (client_key, hello_box, hello_box_size, key, "HELLO", 0);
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

    //  Ciphertext for the client transient key C'
    rc = encapsulate (put_name (welcome, "WELCOME"), secret, transient_public,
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
            crypt_box (welcome_box, client_ciphertext, text_size, key,
                       "WELCOME", 0);
            _keys.mix_hash (welcome_box, text_size + mac_size);
            _keys.mix_key (secret);
            _keys.derive_key ("CLIENT", session_keys_->client);
            _keys.derive_key ("SERVER", session_keys_->server);
        }
    }
    sodium_memzero (secret, sizeof secret);
    sodium_memzero (key, sizeof key);
    clear ();
    return rc == 0 ? 0 : -1;
}

//  crypt_session_t

zmq::crypt_session_t::crypt_session_t () :
    _encode_number (0), _decode_number (0)
{
    memset (_encode_key, 0, sizeof _encode_key);
    memset (_decode_key, 0, sizeof _decode_key);
}

zmq::crypt_session_t::~crypt_session_t ()
{
    sodium_memzero (_encode_key, sizeof _encode_key);
    sodium_memzero (_decode_key, sizeof _decode_key);
}

void zmq::crypt_session_t::set_keys (const uint8_t *encode_key_,
                                     const uint8_t *decode_key_)
{
    memcpy (_encode_key, encode_key_, sizeof _encode_key);
    memcpy (_decode_key, decode_key_, sizeof _decode_key);
}

void zmq::crypt_session_t::produce (msg_t *msg_,
                                    const char *name_,
                                    const uint8_t *text_,
                                    size_t size_)
{
    const int rc = msg_->init_size (1 + strlen (name_) + mac_size + size_);
    errno_assert (rc == 0);
    uint8_t *const box =
      put_name (static_cast<uint8_t *> (msg_->data ()), name_);
    crypt_box (box, text_, size_, _encode_key, name_, _encode_number++);
}

int zmq::crypt_session_t::open (uint8_t *text_,
                                const uint8_t *command_,
                                size_t size_,
                                const char *name_)
{
    const size_t name_size = 1 + strlen (name_);
    return crypt_box_open (text_, command_ + name_size, size_ - name_size,
                           _decode_key, name_, _decode_number++);
}

//  These flags of msg_t are identical to the payload flags.
static const uint8_t flag_mask = zmq::msg_t::more | zmq::msg_t::command;
static const size_t flags_size = 1;

void zmq::crypt_session_t::encode (msg_t *msg_)
{
    uint8_t flags = msg_->flags () & flag_mask;

    //  The name of a SUBSCRIBE or CANCEL command is not part of the message.
    const char *name = NULL;
    size_t name_size = 0;
    if (msg_->is_subscribe ()) {
        name = sub_cmd_name;
        name_size = msg_t::sub_cmd_name_size;
    } else if (msg_->is_cancel ()) {
        name = cancel_cmd_name;
        name_size = msg_t::cancel_cmd_name_size;
    }
    if (name)
        flags |= msg_t::command;

    const size_t payload_size = flags_size + name_size + msg_->size ();
    msg_t command;
    const int rc =
      command.init_size (message_name_size + mac_size + payload_size);
    errno_assert (rc == 0);

    //  Write the payload where the encrypted data will be.
    uint8_t *const box =
      put_name (static_cast<uint8_t *> (command.data ()), "MESSAGE");
    uint8_t *const payload = box + mac_size;
    payload[0] = flags;
    if (name)
        memcpy (payload + flags_size, name, name_size);
    if (msg_->size () > 0)
        memcpy (payload + flags_size + name_size, msg_->data (), msg_->size ());
    crypt_box (box, payload, payload_size, _encode_key, "MESSAGE",
               _encode_number++);

    msg_->move (command);
}

int zmq::crypt_session_t::decode (msg_t *msg_, int *error_event_code_)
{
    uint8_t *const message = static_cast<uint8_t *> (msg_->data ());
    const size_t size = msg_->size ();

    if (!crypt_is_command (message, size, "MESSAGE")) {
        *error_event_code_ = ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND;
        errno = EPROTO;
        return -1;
    }
    if (size < message_name_size + mac_size + flags_size) {
        *error_event_code_ = ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_MESSAGE;
        errno = EPROTO;
        return -1;
    }

    uint8_t *const payload = message + message_name_size;
    if (open (payload, message, size, "MESSAGE") != 0) {
        *error_event_code_ = ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC;
        errno = EPROTO;
        return -1;
    }

    const uint8_t flags = payload[0];
    const size_t data_size = size - message_name_size - mac_size - flags_size;
    if (data_size > 0)
        memmove (message, payload + flags_size, data_size);
    msg_->shrink (data_size);
    msg_->set_flags (flags & flag_mask);
    return 0;
}

#endif
