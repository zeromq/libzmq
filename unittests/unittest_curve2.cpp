/* SPDX-License-Identifier: MPL-2.0 */

#include "../tests/testutil_unity.hpp"

// TODO: remove this ugly hack
#ifdef close
#undef close
#endif

#include <curve2_tools.hpp>
#include <curve_mechanism_base.hpp>
#include <msg.hpp>

#include <unity.h>

#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

void setUp ()
{
}

void tearDown ()
{
}

#ifdef ZMQ_HAVE_CURVE2

//  Test vectors from http://rfc.zeromq.org/spec:56

typedef std::vector<uint8_t> bytes_t;

static bytes_t seq (int first_, size_t size_)
{
    bytes_t result (size_);
    for (size_t i = 0; i < size_; ++i)
        result[i] = static_cast<uint8_t> (first_ + i);
    return result;
}

static std::string hex (const uint8_t *data_, size_t size_)
{
    std::string result;
    for (size_t i = 0; i < size_; ++i) {
        char buffer[3];
        snprintf (buffer, sizeof buffer, "%02x", data_[i]);
        result += buffer;
    }
    return result;
}

static std::string hash (const bytes_t &data_)
{
    uint8_t result[crypto_hash_sha256_BYTES];
    crypto_hash_sha256 (result, &data_[0], data_.size ());
    return hex (result, sizeof result);
}

static bytes_t make_prologue ()
{
    bytes_t prologue (zmq::curve2_prologue_size, 0);
    for (size_t i = 0; i < 2; ++i) {
        uint8_t *const greeting = &prologue[i * zmq::curve2_greeting_size];
        greeting[0] = 3;
        greeting[1] = 2;
        memcpy (greeting + 2, "CURVE2", 6);
    }
    return prologue;
}

struct key_pair_t
{
    key_pair_t (int seed_) : public_key (1216), secret_key (seq (seed_, 32))
    {
        TEST_ASSERT_EQUAL_INT (
          0, zmq::curve2_public_key (&public_key[0], &secret_key[0]));
    }
    bytes_t public_key;
    bytes_t secret_key;
};

static std::string box (const char *command_,
                        const char *prefix_,
                        const bytes_t &text_,
                        const uint8_t *key_)
{
    bytes_t result (text_.size () + crypto_secretbox_MACBYTES);
    zmq::curve2_box (&result[0], &text_[0], text_.size (), prefix_, key_);
    return hex (reinterpret_cast<const uint8_t *> (command_), strlen (command_))
           + hex (&result[0], result.size ());
}

template <size_t N> static bytes_t text (const char (&data_)[N])
{
    return bytes_t (data_, data_ + N - 1);
}

static std::string message (zmq::curve_encoding_t *encoding_,
                            const char *data_,
                            size_t size_,
                            unsigned char flags_)
{
    zmq::msg_t msg;
    msg.init_size (size_);
    memcpy (msg.data (), data_, size_);
    msg.set_flags (flags_);
    TEST_ASSERT_EQUAL_INT (0, encoding_->encode (&msg));
    const std::string result =
      hex (static_cast<uint8_t *> (msg.data ()), msg.size ());
    msg.close ();
    return result;
}

struct vectors_t
{
    const char *session_key;
    const char *hello;
    const char *welcome;
    const char *initiate;
    const char *ready;
    const char *error;
    const char *message_1;
    const char *message_2;
    const char *message_3;
};

static void test_vectors (bool anonymous_, const vectors_t &expected_)
{
    const bytes_t prologue = make_prologue ();
    const key_pair_t server_keys (0);
    const key_pair_t client_keys (32);

    zmq::curve2_client_handshake_t client (
      &prologue[0], prologue.size (), &server_keys.public_key[0],
      anonymous_ ? NULL : &client_keys.public_key[0],
      anonymous_ ? NULL : &client_keys.secret_key[0]);
    zmq::curve2_server_handshake_t server (&prologue[0], prologue.size (),
                                           &server_keys.public_key[0],
                                           &server_keys.secret_key[0]);

    bytes_t hello (client.hello_size ());
    if (!anonymous_)
        TEST_ASSERT_EQUAL_INT (zmq::curve2_max_hello_size, hello.size ());
    TEST_ASSERT_EQUAL_INT (
      0, client.produce_hello (&hello[0], &seq (64, 32)[0], &seq (96, 64)[0]));
    TEST_ASSERT_EQUAL_STRING (expected_.hello, hash (hello).c_str ());

    uint8_t server_session[32];
    TEST_ASSERT_EQUAL_INT (
      0, server.process_hello (&hello[0], hello.size (), server_session,
                               &seq (160, 64)[0], &seq (16, 64)[0]));
    TEST_ASSERT_EQUAL_STRING (expected_.welcome,
                              hash (server.welcome ()).c_str ());
    TEST_ASSERT_TRUE (server.client_key ()
                      == (anonymous_ ? bytes_t () : client_keys.public_key));

    uint8_t session[32];
    TEST_ASSERT_EQUAL_INT (0, client.process_welcome (&server.welcome ()[0],
                                                      server.welcome ().size (),
                                                      session));
    TEST_ASSERT_EQUAL_STRING (expected_.session_key,
                              hex (session, 32).c_str ());
    TEST_ASSERT_EQUAL_MEMORY (session, server_session, 32);

    TEST_ASSERT_EQUAL_STRING (expected_.initiate,
                              box ("\x08INITIATE", "CurveZMQINITIATE",
                                   text ("\x0bSocket-Type\0\0\0\x06"
                                         "DEALER"
                                         "\x08Identity\0\0\0\0"),
                                   session)
                                .c_str ());
    TEST_ASSERT_EQUAL_STRING (expected_.ready,
                              box ("\x05READY", "CurveZMQREADY---",
                                   text ("\x0bSocket-Type\0\0\0\x06"
                                         "ROUTER"),
                                   session)
                                .c_str ());
    TEST_ASSERT_EQUAL_STRING (expected_.error, box ("\x05"
                                                    "ERROR",
                                                    "CurveZMQERROR---",
                                                    text ("\x03"
                                                          "400"),
                                                    session)
                                                 .c_str ());

    zmq::curve_encoding_t client_encoding ("CurveZMQMESSAGEC",
                                           "CurveZMQMESSAGES", false);
    zmq::curve_encoding_t server_encoding ("CurveZMQMESSAGES",
                                           "CurveZMQMESSAGEC", false);
    memcpy (client_encoding.get_writable_precom_buffer (), session, 32);
    memcpy (server_encoding.get_writable_precom_buffer (), session, 32);
    client_encoding.get_and_inc_nonce ();
    server_encoding.get_and_inc_nonce ();
    TEST_ASSERT_EQUAL_STRING (
      expected_.message_1,
      message (&client_encoding, "Hello", 5, zmq::msg_t::more).c_str ());
    TEST_ASSERT_EQUAL_STRING (
      expected_.message_2, message (&client_encoding, "World", 5, 0).c_str ());
    TEST_ASSERT_EQUAL_STRING (
      expected_.message_3,
      message (&server_encoding, "\x04PING\0\0", 7, zmq::msg_t::command)
        .c_str ());
}

void test_vectors_anonymous ()
{
    const vectors_t expected = {
      "f39ad1e6b50c0aa372da2116fc9f0dd378c3ab2064654cc260ddca959daf8e22",
      "0a3ef43d97897c5e0ccbfb6ea22c4a7a7e9fb520e432877cde655a423a91a200",
      "238fc534dd7d9ca1d8eeb9d5135ab8c99e81087a29439b3c5f294c651fc1b805",
      "08494e495449415445fbc548e02e6361629ea80696399361c9ff379f2ff7d964"
      "107c0007e50e3bbc773aabaa225e70b2412c5cc2589572d9cb6a46d8",
      "0552454144590cea0fda903d18b6e408f29dc0a14d6db73ed8dd0d856791109c"
      "3bc0ba2abb6bc0439840101e",
      "054552524f52c1c1ef0759eb5dfd93638bc2e63553e4f49729c7",
      "074d45535341474500000000000000021c94a2b23b81976733b87a1b188804f6"
      "22292ad0743b",
      "074d4553534147450000000000000003ce9a26306326f4ca509170e0329a14ae"
      "f4fd8c1cc85b",
      "074d45535341474500000000000000026aced5f6ad7070cda5aca59dc6f21ad9"
      "a0052e4091c303ec"};
    test_vectors (true, expected);
}

void test_vectors_with_client_key ()
{
    const vectors_t expected = {
      "0a9006972e8c4477c0a8d2f623b90a69f253775a8378399f7d920d02868021f7",
      "c755f61dbc0fbfb3463eb93d6b62e13670ab04106e34365a385e1209daba5499",
      "b5a57a18c90f84f437573563e9a92b1a7d5449e1466aba9fd7163931c845bb06",
      "08494e4954494154458c9f190968bfd38ef8ad5fae957835bcb23332c0966b5a"
      "3d4a4c160ac303a84f6ccd33467f5589b83a5641df82c7e68235a87d",
      "055245414459893fcb984e3b972664b66a9d1cdce295f777480d63197b45e1d9"
      "d422b8da27a7af38095e7861",
      "054552524f52419ea52adcfec3425e13fce0b9f8614eee20461c",
      "074d45535341474500000000000000025a65b2f5924b2b2d53e78485c1cb9160"
      "a6a7d2f1d86b",
      "074d4553534147450000000000000003a955be58c9e38368ce2ce6f46348143c"
      "7ce09578aaa2",
      "074d455353414745000000000000000272f210bd1c750d64756601f9a0f5c04b"
      "c72b4f46fb01b440"};
    test_vectors (false, expected);
}

//  Runs a handshake where one octet of the prologue, HELLO or WELCOME may be
//  modified in transit. Returns true iff both peers have the same session key.
enum target_t
{
    nothing,
    in_prologue,
    in_hello,
    in_welcome
};

static bool handshake (const bytes_t &client_server_key_,
                       const bytes_t *client_public_,
                       const bytes_t *client_secret_,
                       target_t target_ = nothing,
                       size_t index_ = 0)
{
    static const key_pair_t server_keys (0);
    bytes_t prologue = make_prologue ();
    zmq::curve2_client_handshake_t client (
      &prologue[0], prologue.size (), &client_server_key_[0],
      client_public_ ? &(*client_public_)[0] : NULL,
      client_secret_ ? &(*client_secret_)[0] : NULL);
    if (target_ == in_prologue)
        prologue[index_] ^= 1;
    zmq::curve2_server_handshake_t server (&prologue[0], prologue.size (),
                                           &server_keys.public_key[0],
                                           &server_keys.secret_key[0]);
    bytes_t hello (client.hello_size ());
    TEST_ASSERT_EQUAL_INT (0, client.produce_hello (&hello[0]));
    if (target_ == in_hello)
        hello[index_] ^= 1;
    uint8_t server_session[32];
    if (server.process_hello (&hello[0], hello.size (), server_session) != 0)
        return false;
    bytes_t welcome = server.welcome ();
    if (target_ == in_welcome)
        welcome[index_] ^= 1;
    uint8_t client_session[32];
    if (client.process_welcome (&welcome[0], welcome.size (), client_session)
        != 0)
        return false;
    return memcmp (client_session, server_session, 32) == 0;
}

void test_random_keys ()
{
    const key_pair_t server_keys (0);
    const key_pair_t client_keys (32);
    TEST_ASSERT_TRUE (handshake (server_keys.public_key, NULL, NULL));
    TEST_ASSERT_TRUE (handshake (server_keys.public_key,
                                 &client_keys.public_key,
                                 &client_keys.secret_key));
}

void test_wrong_keys ()
{
    const key_pair_t server_keys (0);
    const key_pair_t client_keys (32);
    const key_pair_t other_keys (100);
    TEST_ASSERT_FALSE (handshake (other_keys.public_key, NULL, NULL));
    //  Client that does not own the public key it claims
    TEST_ASSERT_FALSE (handshake (
      server_keys.public_key, &client_keys.public_key, &other_keys.secret_key));
}

void test_modified ()
{
    const key_pair_t server_keys (0);
    const key_pair_t client_keys (32);
    for (int anonymous = 0; anonymous < 2; ++anonymous) {
        const bytes_t *const pk = anonymous ? NULL : &client_keys.public_key;
        const bytes_t *const sk = anonymous ? NULL : &client_keys.secret_key;
        for (size_t i = 0; i < zmq::curve2_prologue_size; ++i)
            TEST_ASSERT_FALSE (
              handshake (server_keys.public_key, pk, sk, in_prologue, i));
        for (size_t i = 0; i < (anonymous ? 2360u : 3576u); ++i)
            TEST_ASSERT_FALSE (
              handshake (server_keys.public_key, pk, sk, in_hello, i));
        for (size_t i = 0; i < (anonymous ? 1144u : 2264u); ++i)
            TEST_ASSERT_FALSE (
              handshake (server_keys.public_key, pk, sk, in_welcome, i));
    }
}

void test_wrong_sizes ()
{
    const bytes_t prologue = make_prologue ();
    const key_pair_t server_keys (0);
    uint8_t session[32];
    const bytes_t data (4096, 0);
    for (size_t size = 0; size < data.size (); ++size) {
        zmq::curve2_server_handshake_t server (&prologue[0], prologue.size (),
                                               &server_keys.public_key[0],
                                               &server_keys.secret_key[0]);
        TEST_ASSERT_EQUAL_INT (-1,
                               server.process_hello (&data[0], size, session));
        zmq::curve2_client_handshake_t client (&prologue[0], prologue.size (),
                                               &server_keys.public_key[0], NULL,
                                               NULL);
        TEST_ASSERT_EQUAL_INT (
          -1, client.process_welcome (&data[0], size, session));
    }
}

static bool is_next (zmq::curve2_message_sequence_t *sequence_, uint8_t nonce_)
{
    uint8_t data[33] = "\x07MESSAGE";
    data[15] = nonce_;
    return sequence_->is_next (data, sizeof data);
}

void test_message_sequence ()
{
    zmq::curve2_message_sequence_t valid;
    for (uint8_t nonce = 2; nonce < 10; ++nonce)
        TEST_ASSERT_TRUE (is_next (&valid, nonce));

    //  Missing, and repeated
    TEST_ASSERT_FALSE (is_next (&valid, 11));
    zmq::curve2_message_sequence_t repeated;
    TEST_ASSERT_TRUE (is_next (&repeated, 2));
    TEST_ASSERT_FALSE (is_next (&repeated, 2));

    //  The first one
    zmq::curve2_message_sequence_t too_low, too_high;
    TEST_ASSERT_FALSE (is_next (&too_low, 1));
    TEST_ASSERT_FALSE (is_next (&too_high, 3));
}

#endif

int main ()
{
    setup_test_environment ();

    UNITY_BEGIN ();
#ifdef ZMQ_HAVE_CURVE2
    TEST_ASSERT_TRUE (sodium_init () != -1);
    RUN_TEST (test_vectors_anonymous);
    RUN_TEST (test_vectors_with_client_key);
    RUN_TEST (test_random_keys);
    RUN_TEST (test_wrong_keys);
    RUN_TEST (test_modified);
    RUN_TEST (test_wrong_sizes);
    RUN_TEST (test_message_sequence);
#endif
    return UNITY_END ();
}
