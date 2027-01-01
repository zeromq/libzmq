/* SPDX-License-Identifier: MPL-2.0 */

#include "../tests/testutil_unity.hpp"

// TODO: remove this ugly hack
#ifdef close
#undef close
#endif

#include <crypt_tools.hpp>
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

template <size_t N> static bytes_t text (const char (&data_)[N])
{
    return bytes_t (data_, data_ + N - 1);
}

static bytes_t transcript_hash (const bytes_t &prologue_,
                                const bytes_t &offer_,
                                const bytes_t &select_)
{
    bytes_t hash (zmq::crypt_hash_size);
    zmq::crypt_transcript_hash (&hash[0], &prologue_[0], prologue_.size (),
                                &offer_[0], offer_.size (), &select_[0],
                                select_.size ());
    return hash;
}

static bytes_t make_hash ()
{
    return transcript_hash (make_prologue (), zmq::crypt_make_offer (),
                            zmq::crypt_make_select ());
}

static std::string to_hex (zmq::msg_t *msg_)
{
    const std::string result =
      hex (static_cast<uint8_t *> (msg_->data ()), msg_->size ());
    msg_->close ();
    return result;
}

static std::string command (zmq::crypt_session_t *session_,
                            const char *name_,
                            const bytes_t &text_)
{
    zmq::msg_t msg;
    session_->produce (&msg, name_, &text_[0], text_.size ());
    return to_hex (&msg);
}

static void init_message (zmq::msg_t *msg_,
                          const char *data_,
                          size_t size_,
                          unsigned char flags_)
{
    msg_->init_size (size_);
    memcpy (msg_->data (), data_, size_);
    msg_->set_flags (flags_);
}

static std::string message (zmq::crypt_session_t *session_,
                            const char *data_,
                            size_t size_,
                            unsigned char flags_)
{
    zmq::msg_t msg;
    init_message (&msg, data_, size_, flags_);
    session_->encode (&msg);
    return to_hex (&msg);
}

void test_vectors_negotiation ()
{
    const bytes_t offer = zmq::crypt_make_offer ();
    const bytes_t select = zmq::crypt_make_select ();
    const bytes_t hash = make_hash ();
    TEST_ASSERT_EQUAL_STRING (
      "054f4646455206537569746573000000095857494e472d4b4559",
      hex (&offer[0], offer.size ()).c_str ());
    TEST_ASSERT_EQUAL_STRING (
      "0653454c454354055375697465000000095857494e472d4b4559",
      hex (&select[0], select.size ()).c_str ());
    TEST_ASSERT_EQUAL_STRING (
      "5182f57fb72209b0024b43b9e1c93127d9789e9c1141e16e5ed1e9230b851499",
      hex (&hash[0], hash.size ()).c_str ());
}

struct vectors_t
{
    const char *hello;
    const char *welcome;
    const char *client_key;
    const char *server_key;
    const char *initiate;
    const char *ready;
    const char *error;
    const char *message_1;
    const char *message_2;
    const char *message_3;
};

static void test_vectors (bool anonymous_, const vectors_t &expected_)
{
    const bytes_t transcript = make_hash ();
    const key_pair_t server_keys (0);
    const key_pair_t client_keys (32);

    zmq::crypt_client_handshake_t client (
      &server_keys.public_key[0],
      anonymous_ ? NULL : &client_keys.public_key[0],
      anonymous_ ? NULL : &client_keys.secret_key[0]);
    zmq::crypt_server_handshake_t server (&server_keys.public_key[0],
                                          &server_keys.secret_key[0]);

    bytes_t hello (client.hello_size ());
    TEST_ASSERT_EQUAL_INT (anonymous_ ? 2358 : 3574, hello.size ());
    TEST_ASSERT_EQUAL_INT (0, client.produce_hello (&transcript[0], &hello[0],
                                                    &seq (64, 32)[0],
                                                    &seq (96, 64)[0]));
    TEST_ASSERT_EQUAL_STRING (expected_.hello, hash (hello).c_str ());

    zmq::crypt_session_keys_t server_keys_out;
    TEST_ASSERT_EQUAL_INT (
      0, server.process_hello (&transcript[0], &hello[0], hello.size (),
                               &server_keys_out, &seq (160, 64)[0],
                               &seq (16, 64)[0]));
    TEST_ASSERT_EQUAL_STRING (expected_.welcome,
                              hash (server.welcome ()).c_str ());
    TEST_ASSERT_TRUE (server.client_key ()
                      == (anonymous_ ? bytes_t () : client_keys.public_key));

    zmq::crypt_session_keys_t keys;
    TEST_ASSERT_EQUAL_INT (0, client.process_welcome (&server.welcome ()[0],
                                                      server.welcome ().size (),
                                                      &keys));
    TEST_ASSERT_EQUAL_STRING (expected_.client_key,
                              hex (keys.client, sizeof keys.client).c_str ());
    TEST_ASSERT_EQUAL_STRING (expected_.server_key,
                              hex (keys.server, sizeof keys.server).c_str ());
    TEST_ASSERT_EQUAL_MEMORY (keys.client, server_keys_out.client,
                              sizeof keys.client);
    TEST_ASSERT_EQUAL_MEMORY (keys.server, server_keys_out.server,
                              sizeof keys.server);

    zmq::crypt_session_t client_session, server_session, refusing_session;
    client_session.set_keys (keys.client, keys.server);
    server_session.set_keys (keys.server, keys.client);
    refusing_session.set_keys (keys.server, keys.client);

    TEST_ASSERT_EQUAL_STRING (expected_.initiate,
                              command (&client_session, "INITIATE",
                                       text ("\x0bSocket-Type\0\0\0\x06"
                                             "DEALER"
                                             "\x08Identity\0\0\0\0"))
                                .c_str ());
    TEST_ASSERT_EQUAL_STRING (expected_.ready,
                              command (&server_session, "READY",
                                       text ("\x0bSocket-Type\0\0\0\x06"
                                             "ROUTER"))
                                .c_str ());
    TEST_ASSERT_EQUAL_STRING (expected_.error,
                              command (&refusing_session, "ERROR",
                                       text ("\x03"
                                             "400"))
                                .c_str ());
    TEST_ASSERT_EQUAL_STRING (
      expected_.message_1,
      message (&client_session, "Hello", 5, zmq::msg_t::more).c_str ());
    TEST_ASSERT_EQUAL_STRING (
      expected_.message_2, message (&client_session, "World", 5, 0).c_str ());
    TEST_ASSERT_EQUAL_STRING (
      expected_.message_3,
      message (&server_session, "\x04PING\0\0", 7, zmq::msg_t::command)
        .c_str ());
}

void test_vectors_anonymous ()
{
    const vectors_t expected = {
      "925c9fbf5cb0de7f0f3ebc83a32138936268288c78f32be1c06aa97be597d4b9",
      "2054a803db3e088bafc7d8fd8dfaeb17b344a2ff89505669d824cd45067c909c",
      "3a7a6efda33cd31af04302112ef90e70ab01e336360918cb1ee012e547ce4b10",
      "d3d258504990a367d5d0aaaf298799abd1b085e8838146e0748f57ca1d1f1f54",
      "08494e495449415445e8d0df87e11d9252e4235260ed0def8d8b49212a5c6c39"
      "c54c6d516c9216c6bf67de577d53855336313541ae29516903ab35fa",
      "0552454144591fcfc1da436f3979db9146832a654ff266b27b0e568d107037b5"
      "cf666637a1b573141b52c72e",
      "054552524f52666a2b2e33d74be5a3ffdcdb3f7bea36310ca83c",
      "074d45535341474504e5d9d8cba51ee3a300d0ef3fe2ff8d8369bfaaab5c",
      "074d455353414745fd3e96a84f1fd6f1a9e0e050c9b58e6982ac99e13de6",
      "074d455353414745489e17eca81d73419306d55e732d86d213fcbb694303b712"};
    test_vectors (true, expected);
}

void test_vectors_with_client_key ()
{
    const vectors_t expected = {
      "a1809e5307d03ef9532606935a2e1edc167de4e0965896584797b2618b9d6ea4",
      "9f91f01b2f3cc6d69ea9542f238f3f071a008460c0b0e80435a44718d2448a18",
      "d337313ce38f2a4da92eb2458bbb3cd838d9fe10fb279009b35c60e858830d37",
      "fc9881f89303581689591850fd6c212d3a918237bf6ea33cd966b9e986e1bfaf",
      "08494e495449415445b2e8960e96c511714eaee2e1c968bf0f895042076f391c"
      "591dcb1e7a349bb17f86cb4d99b0367f3df456d364f7eda621411e56",
      "05524541445915e27631371110a2fbb0529673102c58048057825c8708370b3f"
      "14331f90fc63ef63c52cba80",
      "054552524f525bf11736e7ed2467d49dd16337eca7073499712c",
      "074d45535341474545c30c2d5cdf9500331bb7361e4bb81373f6036d8286",
      "074d455353414745af79e23587e8035fc5190cda2cf8d5d663a993bbd19a",
      "074d455353414745eb93efe5574d709930e2808746b277a7cc2142d954e01983"};
    test_vectors (false, expected);
}

//  Runs a handshake where one octet of a command, or of what was sent before
//  the HELLO command, may be modified in transit. Returns true iff both peers
//  have the same session keys.
enum target_t
{
    nothing,
    in_prologue,
    in_offer,
    in_select,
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
    bytes_t offer = zmq::crypt_make_offer ();
    bytes_t select = zmq::crypt_make_select ();
    const bytes_t client_hash = transcript_hash (prologue, offer, select);
    if (target_ == in_prologue)
        prologue[index_] ^= 1;
    if (target_ == in_offer)
        offer[index_] ^= 1;
    if (target_ == in_select)
        select[index_] ^= 1;
    const bytes_t server_hash = transcript_hash (prologue, offer, select);

    zmq::crypt_client_handshake_t client (
      &client_server_key_[0], client_public_ ? &(*client_public_)[0] : NULL,
      client_secret_ ? &(*client_secret_)[0] : NULL);
    zmq::crypt_server_handshake_t server (&server_keys.public_key[0],
                                          &server_keys.secret_key[0]);
    bytes_t hello (client.hello_size ());
    TEST_ASSERT_EQUAL_INT (0,
                           client.produce_hello (&client_hash[0], &hello[0]));
    if (target_ == in_hello)
        hello[index_] ^= 1;
    zmq::crypt_session_keys_t server_session;
    if (server.process_hello (&server_hash[0], &hello[0], hello.size (),
                              &server_session)
        != 0)
        return false;
    bytes_t welcome = server.welcome ();
    if (target_ == in_welcome)
        welcome[index_] ^= 1;
    zmq::crypt_session_keys_t client_session;
    if (client.process_welcome (&welcome[0], welcome.size (), &client_session)
        != 0)
        return false;
    return memcmp (client_session.client, server_session.client,
                   sizeof client_session.client)
             == 0
           && memcmp (client_session.server, server_session.server,
                      sizeof client_session.server)
                == 0;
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
        for (size_t i = 0; i < zmq::crypt_make_offer ().size (); ++i)
            TEST_ASSERT_FALSE (
              handshake (server_keys.public_key, pk, sk, in_offer, i));
        for (size_t i = 0; i < zmq::crypt_make_select ().size (); ++i)
            TEST_ASSERT_FALSE (
              handshake (server_keys.public_key, pk, sk, in_select, i));
        for (size_t i = 0; i < (anonymous ? 2358u : 3574u); ++i)
            TEST_ASSERT_FALSE (
              handshake (server_keys.public_key, pk, sk, in_hello, i));
        for (size_t i = 0; i < (anonymous ? 1144u : 2264u); ++i)
            TEST_ASSERT_FALSE (
              handshake (server_keys.public_key, pk, sk, in_welcome, i));
    }
}

void test_wrong_sizes ()
{
    const bytes_t transcript = make_hash ();
    const key_pair_t server_keys (0);
    zmq::crypt_session_keys_t keys;
    const bytes_t data (4096, 0);
    for (size_t size = 0; size < data.size (); ++size) {
        zmq::crypt_server_handshake_t server (&server_keys.public_key[0],
                                              &server_keys.secret_key[0]);
        TEST_ASSERT_EQUAL_INT (
          -1, server.process_hello (&transcript[0], &data[0], size, &keys));
        zmq::crypt_client_handshake_t client (&server_keys.public_key[0], NULL,
                                              NULL);
        TEST_ASSERT_EQUAL_INT (-1,
                               client.process_welcome (&data[0], size, &keys));
    }
}

//  Negotiation

static std::string
property (const char *name_, const std::string &value_, size_t missing_ = 0)
{
    std::string result (1, static_cast<char> (strlen (name_)));
    result += name_;
    const size_t size = value_.size () + missing_;
    result += std::string (2, '\0');
    result += static_cast<char> (size >> 8);
    result += static_cast<char> (size & 0xff);
    return result + value_;
}

static zmq::crypt_negotiation_result_t
check_offer (const std::string &metadata_)
{
    const std::string offer = "\x05OFFER" + metadata_;
    return zmq::crypt_check_offer (
      reinterpret_cast<const uint8_t *> (offer.data ()), offer.size ());
}

static zmq::crypt_negotiation_result_t
check_select (const std::string &metadata_)
{
    const std::string select = "\x06SELECT" + metadata_;
    return zmq::crypt_check_select (
      reinterpret_cast<const uint8_t *> (select.data ()), select.size ());
}

void test_offer ()
{
    const zmq::crypt_negotiation_result_t ok = zmq::crypt_negotiation_ok;
    const zmq::crypt_negotiation_result_t malformed =
      zmq::crypt_negotiation_malformed;
    const zmq::crypt_negotiation_result_t no_suite =
      zmq::crypt_negotiation_no_suite;

    //  Names of suites and properties that we do not know are ignored
    TEST_ASSERT_EQUAL_INT (ok, check_offer (property ("Suites", "XWING-KEY")));
    TEST_ASSERT_EQUAL_INT (ok, check_offer (property ("sUITES", "XWING-KEY")));
    TEST_ASSERT_EQUAL_INT (ok,
                           check_offer (property ("Suites", "A,XWING-KEY,B")));
    TEST_ASSERT_EQUAL_INT (ok,
                           check_offer (property ("Suites", "A,XWING-KEY")));
    TEST_ASSERT_EQUAL_INT (ok, check_offer (property ("X-Other", "")
                                            + property ("Suites", "XWING-KEY")
                                            + property ("X", "value")));

    TEST_ASSERT_EQUAL_INT (no_suite, check_offer (property ("Suites", "")));
    TEST_ASSERT_EQUAL_INT (no_suite, check_offer (property ("Suites", "A,B")));
    TEST_ASSERT_EQUAL_INT (
      no_suite, check_offer (property ("Suites", "XWING-KEY2,2XWING-KEY")));
    TEST_ASSERT_EQUAL_INT (no_suite,
                           check_offer (property ("Suites", "xwing-key")));

    TEST_ASSERT_EQUAL_INT (malformed, check_offer (""));
    TEST_ASSERT_EQUAL_INT (malformed,
                           check_offer (property ("Suite", "XWING-KEY")));
    TEST_ASSERT_EQUAL_INT (malformed,
                           check_offer (property ("Suites", "XWING-KEY")
                                        + property ("suites", "XWING-KEY")));
    TEST_ASSERT_EQUAL_INT (malformed,
                           check_offer (property ("Suites", "XWING-KEY", 1)));
    TEST_ASSERT_EQUAL_INT (
      malformed, check_offer (property ("Suites", "XWING-KEY") + "x"));
    TEST_ASSERT_EQUAL_INT (
      malformed,
      check_offer (property ("Suites", "XWING-KEY") + property ("", "")));
    TEST_ASSERT_EQUAL_INT (
      malformed,
      check_offer (property ("Suites", "XWING-KEY") + property ("a b", "")));

    //  Every truncated command is refused
    const std::string valid = property ("Suites", "XWING-KEY");
    for (size_t size = 0; size < valid.size (); ++size)
        TEST_ASSERT_EQUAL_INT (malformed, check_offer (valid.substr (0, size)));

    //  The largest command, and one that is too large
    const size_t rest = zmq::crypt_max_negotiation_command_size - 6
                        - valid.size () - property ("X", "").size ();
    TEST_ASSERT_EQUAL_INT (
      ok, check_offer (valid + property ("X", std::string (rest, 'x'))));
    TEST_ASSERT_EQUAL_INT (
      malformed,
      check_offer (valid + property ("X", std::string (rest + 1, 'x'))));
}

void test_select ()
{
    TEST_ASSERT_EQUAL_INT (zmq::crypt_negotiation_ok,
                           check_select (property ("Suite", "XWING-KEY")));
    TEST_ASSERT_EQUAL_INT (zmq::crypt_negotiation_ok,
                           check_select (property ("Suite", "XWING-KEY")
                                         + property ("X-Other", "1")));
    TEST_ASSERT_EQUAL_INT (zmq::crypt_negotiation_no_suite,
                           check_select (property ("Suite", "A")));
    TEST_ASSERT_EQUAL_INT (zmq::crypt_negotiation_no_suite,
                           check_select (property ("Suite", "A,XWING-KEY")));
    TEST_ASSERT_EQUAL_INT (zmq::crypt_negotiation_malformed,
                           check_select (property ("Suites", "XWING-KEY")));
    TEST_ASSERT_EQUAL_INT (zmq::crypt_negotiation_malformed, check_select (""));
}

//  Session

static void init_sessions (zmq::crypt_session_t *client_,
                           zmq::crypt_session_t *server_)
{
    const bytes_t client_key = seq (1, 32);
    const bytes_t server_key = seq (2, 32);
    client_->set_keys (&client_key[0], &server_key[0]);
    server_->set_keys (&server_key[0], &client_key[0]);
}

static int copy_and_decode (zmq::crypt_session_t *session_,
                            zmq::msg_t *msg_,
                            int *error_ = NULL)
{
    zmq::msg_t copy;
    copy.init_size (msg_->size ());
    memcpy (copy.data (), msg_->data (), msg_->size ());
    int error = 0;
    const int rc = session_->decode (&copy, &error);
    if (error_)
        *error_ = error;
    copy.close ();
    return rc;
}

void test_messages ()
{
    zmq::crypt_session_t client, server;
    init_sessions (&client, &server);
    for (size_t size = 0; size < 3000; size += size < 100 ? 1 : 97) {
        const bytes_t data = seq (static_cast<int> (size), size + 1);
        zmq::msg_t msg;
        init_message (&msg, reinterpret_cast<const char *> (&data[0]), size,
                      size % 2 ? zmq::msg_t::more : 0);
        client.encode (&msg);
        TEST_ASSERT_EQUAL_INT (size + 8 + 16 + 1, msg.size ());
        int error;
        TEST_ASSERT_EQUAL_INT (0, server.decode (&msg, &error));
        TEST_ASSERT_EQUAL_INT (size, msg.size ());
        TEST_ASSERT_EQUAL_INT (size % 2 ? zmq::msg_t::more : 0, msg.flags ());
        if (size > 0)
            TEST_ASSERT_EQUAL_MEMORY (&data[0], msg.data (), size);
        msg.close ();
    }
}

//  An attacker who repeats, removes, reorders, reflects or modifies a command
void test_message_attacks ()
{
    for (int attack = 0; attack < 5; ++attack) {
        zmq::crypt_session_t client, server;
        init_sessions (&client, &server);
        zmq::msg_t first, second;
        init_message (&first, "1", 1, 0);
        init_message (&second, "2", 1, 0);
        client.encode (&first);
        client.encode (&second);
        int error = 0;
        switch (attack) {
            case 0:
                TEST_ASSERT_EQUAL_INT (0, copy_and_decode (&server, &first));
                TEST_ASSERT_EQUAL_INT (0, copy_and_decode (&server, &second));
                break;
            case 1:
                TEST_ASSERT_EQUAL_INT (0, copy_and_decode (&server, &first));
                TEST_ASSERT_EQUAL_INT (
                  -1, copy_and_decode (&server, &first, &error));
                break;
            case 2:
                TEST_ASSERT_EQUAL_INT (
                  -1, copy_and_decode (&server, &second, &error));
                break;
            case 3:
                TEST_ASSERT_EQUAL_INT (
                  -1, copy_and_decode (&client, &first, &error));
                break;
            default:
                static_cast<uint8_t *> (first.data ())[first.size () - 1] ^= 1;
                TEST_ASSERT_EQUAL_INT (
                  -1, copy_and_decode (&server, &first, &error));
        }
        if (attack > 0)
            TEST_ASSERT_EQUAL_INT (ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC,
                                   error);
        first.close ();
        second.close ();
    }
}

void test_malformed_messages ()
{
    zmq::crypt_session_t client, server;
    init_sessions (&client, &server);
    const std::string data = "\x07MESSAGE" + std::string (16, 'x');
    for (size_t size = 0; size <= data.size (); ++size) {
        zmq::msg_t msg;
        init_message (&msg, data.data (), size, 0);
        int error = 0;
        TEST_ASSERT_EQUAL_INT (-1, server.decode (&msg, &error));
        TEST_ASSERT_EQUAL_INT (
          size < 8 ? ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND
                   : ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_MESSAGE,
          error);
        msg.close ();
    }
}

//  A box opens only as the command that it was created for
void test_renamed_command ()
{
    zmq::crypt_session_t client, server;
    init_sessions (&client, &server);
    const bytes_t reason = text ("\x03"
                                 "400");
    zmq::msg_t msg;
    server.produce (&msg, "READY", &reason[0], reason.size ());
    uint8_t opened[64];
    TEST_ASSERT_EQUAL_INT (
      -1, client.open (opened, static_cast<uint8_t *> (msg.data ()),
                       msg.size (), "ERROR"));
    msg.close ();
}

#endif

int main ()
{
    setup_test_environment ();

    UNITY_BEGIN ();
#ifdef ZMQ_HAVE_CRYPT
    TEST_ASSERT_TRUE (sodium_init () != -1);
    RUN_TEST (test_vectors_negotiation);
    RUN_TEST (test_vectors_anonymous);
    RUN_TEST (test_vectors_with_client_key);
    RUN_TEST (test_random_keys);
    RUN_TEST (test_wrong_keys);
    RUN_TEST (test_modified);
    RUN_TEST (test_wrong_sizes);
    RUN_TEST (test_offer);
    RUN_TEST (test_select);
    RUN_TEST (test_messages);
    RUN_TEST (test_message_attacks);
    RUN_TEST (test_malformed_messages);
    RUN_TEST (test_renamed_command);
#endif
    return UNITY_END ();
}
