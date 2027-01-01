/* SPDX-License-Identifier: MPL-2.0 */

#include "../tests/testutil_unity.hpp"

// TODO: remove this ugly hack
#ifdef close
#undef close
#endif

#include <crypt_tools.hpp>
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

#ifdef ZMQ_HAVE_CRYPT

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
    bytes_t prologue (zmq::crypt_prologue_size, 0);
    for (size_t i = 0; i < 2; ++i) {
        uint8_t *const greeting = &prologue[i * zmq::crypt_greeting_size];
        greeting[0] = 3;
        greeting[1] = 2;
        memcpy (greeting + 2, "CRYPT", 5);
    }
    return prologue;
}

struct key_pair_t
{
    key_pair_t (int seed_) : public_key (1216), secret_key (seq (seed_, 32))
    {
        TEST_ASSERT_EQUAL_INT (
          0, zmq::crypt_public_key (&public_key[0], &secret_key[0]));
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
    zmq::crypt_box (&result[0], &text_[0], text_.size (), prefix_, key_);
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

    zmq::crypt_client_handshake_t client (
      &prologue[0], prologue.size (), &server_keys.public_key[0],
      anonymous_ ? NULL : &client_keys.public_key[0],
      anonymous_ ? NULL : &client_keys.secret_key[0]);
    zmq::crypt_server_handshake_t server (&prologue[0], prologue.size (),
                                          &server_keys.public_key[0],
                                          &server_keys.secret_key[0]);

    bytes_t hello (client.hello_size ());
    if (!anonymous_)
        TEST_ASSERT_EQUAL_INT (zmq::crypt_max_hello_size, hello.size ());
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
      "72cf81afec3911215aef2da807ca75493db0812b43e59a28a32fbe824048032e",
      "704e2b358c6170f847e0fc0a46eb566cb1bb7a974e1843767b9821630e338c58",
      "0fc7b51531451d904adb2a324f9b06e8620510bb52fe32126cf61f1cdd891725",
      "08494e49544941544539ed9e97c7248bc72349a754d4b2c2998e20f13c21c0ca"
      "f64577379222c337b968febf3369e4528ef0fec662e0747921bb6e35",
      "055245414459afbbd00d535d8ac39ecded501a27de11ff3b2ccd6b0acf98a649"
      "6a9cbb27ebbd929da4251c29",
      "054552524f5270556764c233e0a2e052e0a13b72a44794a9f94d",
      "074d4553534147450000000000000002fd50fabf3f24e24bedc1b693cc49124c"
      "765104028e1c",
      "074d4553534147450000000000000003c71c76074be236ba2f5b4d3016f296ed"
      "1db53b97a952",
      "074d4553534147450000000000000002198e0d59d196e4869c3b6c8e72f58097"
      "5590e889f953fed2"};
    test_vectors (true, expected);
}

void test_vectors_with_client_key ()
{
    const vectors_t expected = {
      "19a6bd75a6ead8b90e93928966640e3779fe47204c24c71f98b95c4ab60fd312",
      "c2eb8fc9c30e2bda09a5815b043f7de30e6ae7da49fb7214fd5531a97b7defcc",
      "1730ea09e4f033de18240301abb3e2be8f4b09d34313de035a6aa26e33a486d8",
      "08494e495449415445ebaddbb51312ae611de3be8a0822a00154ca9777b73383"
      "ca4b75005974b9d8f894acac4860e23fc2474980a628c52a6390a138",
      "0552454144590c563dee9078c2261506bdb3406b1a4216f4e333085f58831d28"
      "928ad5d91bcf63c6ed7551ca",
      "054552524f52673f4c7a1d2c87b9fab9937cacb07827eb799aa7",
      "074d455353414745000000000000000284b2437980bc91f78519a2cba56c8802"
      "4eb808fd6379",
      "074d45535341474500000000000000034f165bc5917296f2b61481c5e98bc957"
      "f877932e8f92",
      "074d45535341474500000000000000023c32480e3555d1367629ca2575eab2d0"
      "de5e6da5eb12fc9d"};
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
    zmq::crypt_client_handshake_t client (
      &prologue[0], prologue.size (), &client_server_key_[0],
      client_public_ ? &(*client_public_)[0] : NULL,
      client_secret_ ? &(*client_secret_)[0] : NULL);
    if (target_ == in_prologue)
        prologue[index_] ^= 1;
    zmq::crypt_server_handshake_t server (&prologue[0], prologue.size (),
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
        for (size_t i = 0; i < zmq::crypt_prologue_size; ++i)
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
        zmq::crypt_server_handshake_t server (&prologue[0], prologue.size (),
                                              &server_keys.public_key[0],
                                              &server_keys.secret_key[0]);
        TEST_ASSERT_EQUAL_INT (-1,
                               server.process_hello (&data[0], size, session));
        zmq::crypt_client_handshake_t client (&prologue[0], prologue.size (),
                                              &server_keys.public_key[0], NULL,
                                              NULL);
        TEST_ASSERT_EQUAL_INT (
          -1, client.process_welcome (&data[0], size, session));
    }
}

static bool is_next (zmq::crypt_message_sequence_t *sequence_, uint8_t nonce_)
{
    uint8_t data[33] = "\x07MESSAGE";
    data[15] = nonce_;
    return sequence_->is_next (data, sizeof data);
}

void test_message_sequence ()
{
    zmq::crypt_message_sequence_t valid;
    for (uint8_t nonce = 2; nonce < 10; ++nonce)
        TEST_ASSERT_TRUE (is_next (&valid, nonce));

    //  Missing, and repeated
    TEST_ASSERT_FALSE (is_next (&valid, 11));
    zmq::crypt_message_sequence_t repeated;
    TEST_ASSERT_TRUE (is_next (&repeated, 2));
    TEST_ASSERT_FALSE (is_next (&repeated, 2));

    //  The first one
    zmq::crypt_message_sequence_t too_low, too_high;
    TEST_ASSERT_FALSE (is_next (&too_low, 1));
    TEST_ASSERT_FALSE (is_next (&too_high, 3));
}

#endif

int main ()
{
    setup_test_environment ();

    UNITY_BEGIN ();
#ifdef ZMQ_HAVE_CRYPT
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
