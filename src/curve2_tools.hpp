/* SPDX-License-Identifier: MPL-2.0 */

#ifndef __ZMQ_CURVE2_TOOLS_HPP_INCLUDED__
#define __ZMQ_CURVE2_TOOLS_HPP_INCLUDED__

#include "platform.hpp"

#ifdef ZMQ_HAVE_CURVE2

#include "sodium.h"

//  CURVE2 (http://rfc.zeromq.org/spec:56) needs the X-Wing KEM
#ifndef crypto_kem_xwing_PUBLICKEYBYTES
#error "CURVE2 needs libsodium 1.0.22 or newer"
#endif

#if crypto_kem_xwing_PUBLICKEYBYTES != 1216                                    \
  || crypto_kem_xwing_SECRETKEYBYTES != 32                                     \
  || crypto_kem_xwing_CIPHERTEXTBYTES != 1120                                  \
  || crypto_kem_xwing_SHAREDSECRETBYTES != 32                                  \
  || crypto_secretbox_KEYBYTES != 32 || crypto_secretbox_NONCEBYTES != 24      \
  || crypto_secretbox_MACBYTES != 16 || crypto_hash_sha256_BYTES != 32
#error "CURVE2 library not built properly"
#endif

#include <stddef.h>
#include <vector>

#include "macros.hpp"
#include "stdint.hpp"

namespace zmq
{
//  The greetings of both peers, except for the signatures
const size_t curve2_greeting_size = 54;
const size_t curve2_prologue_size = 2 * curve2_greeting_size;

//  Size of the HELLO command of a client that has a key. ZMQ_MAXMSGSIZE also
//  applies to handshake commands, so it must not be lower than this.
const size_t curve2_max_hello_size = 3576;

//  The largest INITIATE or READY command that we accept, the other handshake
//  commands have fixed sizes. The peer is not authenticated when we allocate
//  memory to open these, and anyone who has the public key of a server can get
//  as far as INITIATE. This leaves room for a lot of metadata.
const size_t curve2_max_handshake_command_size = 65536;

const size_t curve2_session_key_size = crypto_secretbox_KEYBYTES;

//  Creates a box using a key and nonce prefix that are used only once, so that
//  the short nonce is always 1. The box is crypto_secretbox_MACBYTES larger
//  than the text.
void curve2_box (uint8_t *box_,
                 const uint8_t *text_,
                 size_t text_size_,
                 const char *nonce_prefix_,
                 const uint8_t *key_);

//  Opens a box that was created by curve2_box. Returns 0 on success, -1 if the
//  box is not valid.
int curve2_box_open (uint8_t *text_,
                     const uint8_t *box_,
                     size_t box_size_,
                     const char *nonce_prefix_,
                     const uint8_t *key_);

//  Calculates the public key that belongs to a secret key.
int curve2_public_key (uint8_t *public_key_, const uint8_t *secret_key_);

//  Returns true iff the public key can be used to create a ciphertext.
bool curve2_is_valid_public_key (const uint8_t *public_key_);

//  The transcript hash and the chaining key, see "Calculating the Keys" in the
//  specification.
class curve2_key_schedule_t
{
  public:
    curve2_key_schedule_t (const uint8_t *prologue_,
                           size_t prologue_size_,
                           const uint8_t *server_key_);
    ~curve2_key_schedule_t ();

    void mix_hash (const uint8_t *data_, size_t size_);
    void mix_key (const uint8_t *secret_);
    void derive_key (const char *label_, uint8_t *key_) const;

    //  Discards the secrets. The object cannot be used after this.
    void clear ();

  private:
    uint8_t _hash[crypto_hash_sha256_BYTES];
    uint8_t _chaining_key[crypto_kdf_hkdf_sha256_KEYBYTES];

    ZMQ_NON_COPYABLE_NOR_MOVABLE (curve2_key_schedule_t)
};

//  These two classes create and process the HELLO and WELCOME commands, and
//  calculate the session key. They do not depend on sockets.
//
//  The seed arguments are for verifying the test vectors only. They MUST be
//  NULL for any other use.

class curve2_client_handshake_t
{
  public:
    //  client_public_ and client_secret_ are NULL for an anonymous client.
    curve2_client_handshake_t (const uint8_t *prologue_,
                               size_t prologue_size_,
                               const uint8_t *server_key_,
                               const uint8_t *client_public_,
                               const uint8_t *client_secret_);
    ~curve2_client_handshake_t ();

    //  Discards the secrets. This happens automatically once the session key
    //  was calculated.
    void clear ();

    size_t hello_size () const;
    size_t welcome_size () const;

    //  hello_ must have room for hello_size () octets.
    int produce_hello (uint8_t *hello_,
                       const uint8_t *transient_seed_ = NULL,
                       const uint8_t *ciphertext_seed_ = NULL);

    int process_welcome (const uint8_t *welcome_,
                         size_t size_,
                         uint8_t *session_key_);

  private:
    curve2_key_schedule_t _keys;

    const bool _anonymous;

    //  Server's permanent public key (S)
    uint8_t _server_key[crypto_kem_xwing_PUBLICKEYBYTES];

    //  Our permanent key pair (C, c)
    uint8_t _public_key[crypto_kem_xwing_PUBLICKEYBYTES];
    uint8_t _secret_key[crypto_kem_xwing_SECRETKEYBYTES];

    //  Our transient secret key (c')
    uint8_t _transient_secret[crypto_kem_xwing_SECRETKEYBYTES];

    ZMQ_NON_COPYABLE_NOR_MOVABLE (curve2_client_handshake_t)
};

class curve2_server_handshake_t
{
  public:
    curve2_server_handshake_t (const uint8_t *prologue_,
                               size_t prologue_size_,
                               const uint8_t *public_key_,
                               const uint8_t *secret_key_);
    ~curve2_server_handshake_t ();

    //  Discards the secrets. This happens automatically once the session key
    //  was calculated.
    void clear ();

    static bool is_valid_hello_size (size_t size_);

    //  Processes a HELLO command, and creates the WELCOME command and the
    //  session key.
    int process_hello (const uint8_t *hello_,
                       size_t size_,
                       uint8_t *session_key_,
                       const uint8_t *transient_ciphertext_seed_ = NULL,
                       const uint8_t *client_ciphertext_seed_ = NULL);

    const std::vector<uint8_t> &welcome () const { return _welcome; }

    //  Client's permanent public key (C), empty if the client is anonymous.
    //  The client has not proven that it owns this key until it sends a valid
    //  INITIATE command.
    const std::vector<uint8_t> &client_key () const { return _client_key; }

  private:
    curve2_key_schedule_t _keys;

    //  Our permanent secret key (s)
    uint8_t _secret_key[crypto_kem_xwing_SECRETKEYBYTES];

    std::vector<uint8_t> _client_key;
    std::vector<uint8_t> _welcome;

    ZMQ_NON_COPYABLE_NOR_MOVABLE (curve2_server_handshake_t)
};

//  Detects that an attacker removed MESSAGE commands. CURVE verifies that the
//  nonces of these commands increase, CURVE2 also that there are no gaps.
class curve2_message_sequence_t
{
  public:
    curve2_message_sequence_t ();

    //  Must be called for each command that we receive after the handshake.
    //  Returns false if the command does not have the next nonce. Commands that
    //  are too short to have a nonce are not checked.
    bool is_next (const uint8_t *msg_data_, size_t msg_size_);

  private:
    uint64_t _next_nonce;
};
}

#endif

#endif
