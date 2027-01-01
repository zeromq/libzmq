/* SPDX-License-Identifier: MPL-2.0 */

#ifndef __ZMQ_CRYPT_TOOLS_HPP_INCLUDED__
#define __ZMQ_CRYPT_TOOLS_HPP_INCLUDED__

#include "platform.hpp"

#ifdef ZMQ_HAVE_CRYPT

#include "sodium.h"

//  CRYPT (http://rfc.zeromq.org/spec:56) needs the X-Wing KEM
#ifndef crypto_kem_xwing_PUBLICKEYBYTES
#error "CRYPT needs libsodium 1.0.22 or newer"
#endif

#if crypto_kem_xwing_PUBLICKEYBYTES != 1216                                    \
  || crypto_kem_xwing_SECRETKEYBYTES != 32                                     \
  || crypto_kem_xwing_CIPHERTEXTBYTES != 1120                                  \
  || crypto_kem_xwing_SHAREDSECRETBYTES != 32                                  \
  || crypto_secretbox_KEYBYTES != 32 || crypto_secretbox_NONCEBYTES != 24      \
  || crypto_secretbox_MACBYTES != 16 || crypto_hash_sha256_BYTES != 32
#error "CRYPT library not built properly"
#endif

#include <stddef.h>
#include <map>
#include <string>
#include <vector>

#include "macros.hpp"
#include "stdint.hpp"

namespace zmq
{
class msg_t;

//  The greetings of both peers, except for the signatures
const size_t crypt_greeting_size = 54;
const size_t crypt_prologue_size = 2 * crypt_greeting_size;

//  The largest OFFER or SELECT command
const size_t crypt_max_negotiation_command_size = 4096;

//  ZMQ_MAXMSGSIZE also applies to handshake commands, so it must not be lower
//  than this. The HELLO command is smaller than the largest OFFER command.
const size_t crypt_min_max_msg_size = crypt_max_negotiation_command_size;

//  The largest INITIATE or READY command that we accept, the handshake commands
//  of the suite have fixed sizes. The peer is not authenticated when we
//  allocate memory to open these, and anyone who has the public key of a server
//  can get as far as INITIATE. This leaves room for a lot of metadata.
const size_t crypt_max_handshake_command_size = 65536;

const size_t crypt_hash_size = crypto_hash_sha256_BYTES;
const size_t crypt_session_key_size = crypto_secretbox_KEYBYTES;

//  Creates a box. The key, the name of the command and the number must not be
//  used together for another box. The box is crypto_secretbox_MACBYTES larger
//  than the text, and may overlap it.
void crypt_box (uint8_t *box_,
                const uint8_t *text_,
                size_t text_size_,
                const uint8_t *key_,
                const char *command_name_,
                uint64_t number_);

//  Opens a box that was created by crypt_box. Returns 0 on success, -1 if the
//  box is not valid.
int crypt_box_open (uint8_t *text_,
                    const uint8_t *box_,
                    size_t box_size_,
                    const uint8_t *key_,
                    const char *command_name_,
                    uint64_t number_);

//  Returns true iff the data starts with the size of the name, and the name.
bool crypt_is_command (const uint8_t *data_, size_t size_, const char *name_);

//  The metadata of a command. Names are not case-sensitive.
class crypt_metadata_t
{
  public:
    //  Returns false if the metadata is malformed.
    bool parse (const uint8_t *data_, size_t size_);

    //  Returns NULL if there is no such property. name_ must be lowercase.
    const std::string *find (const char *name_) const;

  private:
    std::map<std::string, std::string> _properties;
};

//  Negotiation. We support one suite, which is XWING-KEY.

extern const char crypt_suite_name[];

std::vector<uint8_t> crypt_make_offer ();
std::vector<uint8_t> crypt_make_select ();

enum crypt_negotiation_result_t
{
    crypt_negotiation_ok,
    crypt_negotiation_malformed,
    //  The client does not offer our suite, or the server chose another one
    crypt_negotiation_no_suite
};

crypt_negotiation_result_t crypt_check_offer (const uint8_t *offer_,
                                              size_t size_);
crypt_negotiation_result_t crypt_check_select (const uint8_t *select_,
                                               size_t size_);

//  The transcript hash after the negotiation. The arguments after the prologue
//  are the whole commands, exactly as they were sent.
void crypt_transcript_hash (uint8_t *hash_,
                            const uint8_t *prologue_,
                            size_t prologue_size_,
                            const uint8_t *offer_,
                            size_t offer_size_,
                            const uint8_t *select_,
                            size_t select_size_);

//  The XWING-KEY suite

//  Calculates the public key that belongs to a secret key.
int crypt_public_key (uint8_t *public_key_, const uint8_t *secret_key_);

//  Returns true iff the public key can be used to create a ciphertext.
bool crypt_is_valid_public_key (const uint8_t *public_key_);

struct crypt_session_keys_t
{
    crypt_session_keys_t ();
    ~crypt_session_keys_t ();

    //  For the data sent by the client, and by the server
    uint8_t client[crypt_session_key_size];
    uint8_t server[crypt_session_key_size];

    ZMQ_NON_COPYABLE_NOR_MOVABLE (crypt_session_keys_t)
};

//  The transcript hash and the chaining key, see "Calculating the Keys" in the
//  specification.
class crypt_key_schedule_t
{
  public:
    crypt_key_schedule_t ();
    ~crypt_key_schedule_t ();

    //  Starts with the transcript hash of the negotiation.
    void begin (const uint8_t *hash_);

    void mix_hash (const uint8_t *data_, size_t size_);
    void mix_key (const uint8_t *secret_);
    void derive_key (const char *label_, uint8_t *key_) const;

    //  Discards the secrets.
    void clear ();

  private:
    uint8_t _hash[crypt_hash_size];
    uint8_t _chaining_key[crypto_kdf_hkdf_sha256_KEYBYTES];

    ZMQ_NON_COPYABLE_NOR_MOVABLE (crypt_key_schedule_t)
};

//  These two classes create and process the HELLO and WELCOME commands, and
//  calculate the session keys. They do not depend on sockets.
//
//  The hash argument is the transcript hash of the negotiation. The seed
//  arguments are for verifying the test vectors only. They MUST be NULL for any
//  other use.

class crypt_client_handshake_t
{
  public:
    //  client_public_ and client_secret_ are NULL for an anonymous client.
    crypt_client_handshake_t (const uint8_t *server_key_,
                              const uint8_t *client_public_,
                              const uint8_t *client_secret_);
    ~crypt_client_handshake_t ();

    //  Discards the secrets. This happens automatically once the session keys
    //  were calculated.
    void clear ();

    size_t hello_size () const;
    size_t welcome_size () const;

    //  hello_ must have room for hello_size () octets.
    int produce_hello (const uint8_t *hash_,
                       uint8_t *hello_,
                       const uint8_t *transient_seed_ = NULL,
                       const uint8_t *ciphertext_seed_ = NULL);

    int process_welcome (const uint8_t *welcome_,
                         size_t size_,
                         crypt_session_keys_t *session_keys_);

  private:
    crypt_key_schedule_t _keys;

    const bool _anonymous;

    //  Server's permanent public key (S)
    uint8_t _server_key[crypto_kem_xwing_PUBLICKEYBYTES];

    //  Our permanent key pair (C, c)
    uint8_t _public_key[crypto_kem_xwing_PUBLICKEYBYTES];
    uint8_t _secret_key[crypto_kem_xwing_SECRETKEYBYTES];

    //  Our transient secret key (c')
    uint8_t _transient_secret[crypto_kem_xwing_SECRETKEYBYTES];

    ZMQ_NON_COPYABLE_NOR_MOVABLE (crypt_client_handshake_t)
};

class crypt_server_handshake_t
{
  public:
    crypt_server_handshake_t (const uint8_t *public_key_,
                              const uint8_t *secret_key_);
    ~crypt_server_handshake_t ();

    //  Discards the secrets. This happens automatically once the session keys
    //  were calculated.
    void clear ();

    static bool is_valid_hello_size (size_t size_);

    //  Processes a HELLO command, and creates the WELCOME command and the
    //  session keys.
    int process_hello (const uint8_t *hash_,
                       const uint8_t *hello_,
                       size_t size_,
                       crypt_session_keys_t *session_keys_,
                       const uint8_t *transient_ciphertext_seed_ = NULL,
                       const uint8_t *client_ciphertext_seed_ = NULL);

    const std::vector<uint8_t> &welcome () const { return _welcome; }

    //  Client's permanent public key (C), empty if the client is anonymous.
    //  The client has not proven that it owns this key until it sends a valid
    //  INITIATE command.
    const std::vector<uint8_t> &client_key () const { return _client_key; }

  private:
    crypt_key_schedule_t _keys;

    //  Our permanent key pair (S, s)
    uint8_t _public_key[crypto_kem_xwing_PUBLICKEYBYTES];
    uint8_t _secret_key[crypto_kem_xwing_SECRETKEYBYTES];

    std::vector<uint8_t> _client_key;
    std::vector<uint8_t> _welcome;

    ZMQ_NON_COPYABLE_NOR_MOVABLE (crypt_server_handshake_t)
};

//  The boxes that a peer sends and receives after the handshake. The peers do
//  not send the number of a box, both count them.
class crypt_session_t
{
  public:
    crypt_session_t ();
    ~crypt_session_t ();

    void set_keys (const uint8_t *encode_key_, const uint8_t *decode_key_);

    //  Creates a command that holds a box.
    void produce (msg_t *msg_,
                  const char *name_,
                  const uint8_t *text_,
                  size_t size_);

    //  Opens the box of a command. text_ must have room for the size of the
    //  command, which must have been checked. Returns -1 if it is not valid.
    int open (uint8_t *text_,
              const uint8_t *command_,
              size_t size_,
              const char *name_);

    //  Convert a message to a MESSAGE command, and back.
    void encode (msg_t *msg_);
    int decode (msg_t *msg_, int *error_event_code_);

  private:
    uint8_t _encode_key[crypt_session_key_size];
    uint8_t _decode_key[crypt_session_key_size];
    uint64_t _encode_number;
    uint64_t _decode_number;

    ZMQ_NON_COPYABLE_NOR_MOVABLE (crypt_session_t)
};
}

#endif

#endif
