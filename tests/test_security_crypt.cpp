/* SPDX-License-Identifier: MPL-2.0 */

#include "testutil.hpp"
#include "testutil_monitoring.hpp"
#include "testutil_unity.hpp"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include <string>

#if !defined ZMQ_HAVE_WINDOWS
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#define closesocket close
#endif

static void stop_proxy ();

void setUp ()
{
    setup_test_context ();
}

void tearDown ()
{
    //  The proxy is still running if an assertion failed
    stop_proxy ();
    teardown_test_context ();
}

const int public_key_size = 1216;
const int secret_key_size = 32;
const size_t z85_public_key_size = 1521;
const size_t z85_secret_key_size = 41;

//  Lowest ZMQ_MAXMSGSIZE that CRYPT accepts
const int min_max_msg_size = 4096;

//  How long to wait for something that must not happen
const int short_timeout = 300;

struct keys_t
{
    char public_key[41];
    char secret_key[41];
    char public_key2[z85_public_key_size];
    char secret_key2[z85_secret_key_size];
};

static keys_t server_keys;
static keys_t client_keys;
static keys_t other_keys;

//  Which keys a socket has
enum
{
    curve_key = 1,
    crypt_key = 2,
    anonymous = 4
};

static void generate (keys_t *keys_)
{
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_curve_keypair (keys_->public_key, keys_->secret_key));
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_crypt_xwing_keypair (keys_->public_key2, keys_->secret_key2));
}

static void set_string (void *socket_, int option_, const char *value_)
{
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_setsockopt (socket_, option_, value_, strlen (value_) + 1));
}

static void set_int (void *socket_, int option_, int value_)
{
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_setsockopt (socket_, option_, &value_, sizeof value_));
}

static void configure_server (void *socket_, int mechanisms_)
{
    set_int (socket_, ZMQ_LINGER, 0);
    set_int (socket_,
             mechanisms_ & crypt_key ? ZMQ_CRYPT_SERVER : ZMQ_CURVE_SERVER, 1);
    if (mechanisms_ & curve_key)
        set_string (socket_, ZMQ_CURVE_SECRETKEY, server_keys.secret_key);
    if (mechanisms_ & crypt_key)
        set_string (socket_, ZMQ_CRYPT_XWING_SECRETKEY,
                    server_keys.secret_key2);
}

static void configure_client (void *socket_, int mechanisms_)
{
    set_int (socket_, ZMQ_LINGER, 0);
    if (mechanisms_ & crypt_key) {
        set_string (socket_, ZMQ_CRYPT_XWING_SERVERKEY,
                    server_keys.public_key2);
        if (!(mechanisms_ & anonymous))
            set_string (socket_, ZMQ_CRYPT_XWING_SECRETKEY,
                        client_keys.secret_key2);
    }
    if (mechanisms_ & curve_key) {
        set_string (socket_, ZMQ_CURVE_SERVERKEY, server_keys.public_key);
        set_string (socket_, ZMQ_CURVE_PUBLICKEY, client_keys.public_key);
        set_string (socket_, ZMQ_CURVE_SECRETKEY, client_keys.secret_key);
    }
}

static void *monitor (void *socket_)
{
    //  An endpoint is not available again immediately after closing a socket
    static int count = 0;
    char endpoint[32];
    snprintf (endpoint, sizeof endpoint, "inproc://monitor-%d", ++count);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_socket_monitor (
      socket_, endpoint,
      ZMQ_EVENT_HANDSHAKE_SUCCEEDED | ZMQ_EVENT_HANDSHAKE_FAILED_NO_DETAIL
        | ZMQ_EVENT_HANDSHAKE_FAILED_AUTH
        | ZMQ_EVENT_HANDSHAKE_FAILED_PROTOCOL));
    void *result = test_context_socket (ZMQ_PAIR);
    set_int (result, ZMQ_LINGER, 0);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_connect (result, endpoint));
    return result;
}

//  Waits for a specific event, and fails if the handshake succeeds instead.
static void
expect_event (void *monitor_, int expected_event_, int expected_value_)
{
    for (int i = 0; i < 50; ++i) {
        int value = 0;
        const int event =
          get_monitor_event_with_timeout (monitor_, &value, NULL, 5000);
        TEST_ASSERT_NOT_EQUAL (-1, event);
        if (event == expected_event_ && value == expected_value_)
            return;
        TEST_ASSERT_NOT_EQUAL (ZMQ_EVENT_HANDSHAKE_SUCCEEDED, event);
    }
    TEST_FAIL_MESSAGE ("expected event did not happen");
}

static void expect_no_message (void *socket_)
{
    char buffer[16];
    set_int (socket_, ZMQ_RCVTIMEO, short_timeout);
    TEST_ASSERT_FAILURE_ERRNO (EAGAIN,
                               zmq_recv (socket_, buffer, sizeof buffer, 0));
}

//  Two connected DEALER sockets with monitors
struct pair_t
{
    pair_t (int server_mechanisms_, int client_mechanisms_)
    {
        server = test_context_socket (ZMQ_DEALER);
        client = test_context_socket (ZMQ_DEALER);
        configure_server (server, server_mechanisms_);
        configure_client (client, client_mechanisms_);
        server_mon = monitor (server);
        client_mon = monitor (client);
    }

    void bind () { bind_loopback_ipv4 (server, endpoint, sizeof endpoint); }

    void connect (const char *endpoint_ = NULL)
    {
        TEST_ASSERT_SUCCESS_ERRNO (
          zmq_connect (client, endpoint_ ? endpoint_ : endpoint));
    }

    void expect_success (int mechanism_)
    {
        expect_event (server_mon, ZMQ_EVENT_HANDSHAKE_SUCCEEDED, mechanism_);
        expect_event (client_mon, ZMQ_EVENT_HANDSHAKE_SUCCEEDED, mechanism_);
        bounce (server, client);
    }

    void close ()
    {
        //  A monitor event blocks the I/O thread if nobody can receive it, so
        //  stop monitoring before closing the other end.
        TEST_ASSERT_SUCCESS_ERRNO (zmq_socket_monitor (client, NULL, 0));
        TEST_ASSERT_SUCCESS_ERRNO (zmq_socket_monitor (server, NULL, 0));
        test_context_socket_close_zero_linger (client);
        test_context_socket_close_zero_linger (server);
        test_context_socket_close_zero_linger (client_mon);
        test_context_socket_close_zero_linger (server_mon);
    }

    void *server;
    void *client;
    void *server_mon;
    void *client_mon;
    char endpoint[MAX_SOCKET_STRING];
};

//  Options

static void test_key_option (int option_, const char *z85_, size_t size_)
{
    void *socket = test_context_socket (ZMQ_DEALER);
    const size_t z85_size = strlen (z85_) + 1;
    uint8_t binary[public_key_size + 1];
    uint8_t received[public_key_size];
    char received_z85[z85_public_key_size];
    TEST_ASSERT_NOT_NULL (zmq_z85_decode (binary, z85_));

    //  Not set yet
    size_t received_size = size_;
    TEST_ASSERT_FAILURE_ERRNO (
      EINVAL, zmq_getsockopt (socket, option_, received, &received_size));

    //  Invalid values
    TEST_ASSERT_FAILURE_ERRNO (EINVAL,
                               zmq_setsockopt (socket, option_, NULL, 0));
    TEST_ASSERT_FAILURE_ERRNO (
      EINVAL, zmq_setsockopt (socket, option_, binary, size_ - 1));
    TEST_ASSERT_FAILURE_ERRNO (
      EINVAL, zmq_setsockopt (socket, option_, binary, size_ + 1));
    TEST_ASSERT_FAILURE_ERRNO (
      EINVAL, zmq_setsockopt (socket, option_, z85_, z85_size - 1));
    std::string bad (z85_);
    bad[7] = '"';
    TEST_ASSERT_FAILURE_ERRNO (
      EINVAL, zmq_setsockopt (socket, option_, bad.c_str (), z85_size));
    TEST_ASSERT_FAILURE_ERRNO (
      EINVAL, zmq_getsockopt (socket, option_, received, &received_size));

    //  Set as text, and get as both
    set_string (socket, option_, z85_);
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_getsockopt (socket, option_, received, &received_size));
    TEST_ASSERT_EQUAL_MEMORY (binary, received, size_);
    received_size = z85_size;
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_getsockopt (socket, option_, received_z85, &received_size));
    TEST_ASSERT_EQUAL_STRING (z85_, received_z85);

    //  Set as binary
    TEST_ASSERT_SUCCESS_ERRNO (zmq_setsockopt (socket, option_, binary, size_));
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_getsockopt (socket, option_, received_z85, &received_size));
    TEST_ASSERT_EQUAL_STRING (z85_, received_z85);

    int mechanism = -1;
    received_size = sizeof mechanism;
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_getsockopt (socket, ZMQ_MECHANISM, &mechanism, &received_size));
    TEST_ASSERT_EQUAL_INT (ZMQ_CRYPT, mechanism);
    test_context_socket_close (socket);
}

void test_options ()
{
    test_key_option (ZMQ_CRYPT_XWING_PUBLICKEY, client_keys.public_key2,
                     public_key_size);
    test_key_option (ZMQ_CRYPT_XWING_SECRETKEY, client_keys.secret_key2,
                     secret_key_size);
    test_key_option (ZMQ_CRYPT_XWING_SERVERKEY, client_keys.public_key2,
                     public_key_size);
}

static void expect_int (void *socket_, int option_, int expected_)
{
    int value = -1;
    size_t size = sizeof value;
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_getsockopt (socket_, option_, &value, &size));
    TEST_ASSERT_EQUAL_INT (expected_, value);
}

void test_server_option ()
{
    void *socket = test_context_socket (ZMQ_DEALER);
    expect_int (socket, ZMQ_CRYPT_SERVER, 0);
    const int invalid = 2;
    TEST_ASSERT_FAILURE_ERRNO (
      EINVAL,
      zmq_setsockopt (socket, ZMQ_CRYPT_SERVER, &invalid, sizeof invalid));

    //  The socket must not fall back to NULL if the key is missing
    set_int (socket, ZMQ_CRYPT_SERVER, 1);
    expect_int (socket, ZMQ_CRYPT_SERVER, 1);
    expect_int (socket, ZMQ_MECHANISM, ZMQ_CRYPT);
    TEST_ASSERT_FAILURE_ERRNO (EINVAL, zmq_bind (socket, "tcp://127.0.0.1:*"));

    set_int (socket, ZMQ_CRYPT_SERVER, 0);
    expect_int (socket, ZMQ_CRYPT_SERVER, 0);
    expect_int (socket, ZMQ_MECHANISM, ZMQ_NULL);

    //  CURVE keys are still used after resetting the option
    set_int (socket, ZMQ_CRYPT_SERVER, 1);
    set_string (socket, ZMQ_CURVE_SECRETKEY, server_keys.secret_key);
    expect_int (socket, ZMQ_MECHANISM, ZMQ_CRYPT);
    set_int (socket, ZMQ_CRYPT_SERVER, 0);
    expect_int (socket, ZMQ_MECHANISM, ZMQ_CURVE);

    //  A socket that has the key of a server is a client
    set_int (socket, ZMQ_CRYPT_SERVER, 1);
    set_string (socket, ZMQ_CRYPT_XWING_SERVERKEY, server_keys.public_key2);
    expect_int (socket, ZMQ_CRYPT_SERVER, 0);
    expect_int (socket, ZMQ_MECHANISM, ZMQ_CRYPT);
    test_context_socket_close (socket);

    //  The message size limit
    socket = test_context_socket (ZMQ_DEALER);
    const int64_t limit = min_max_msg_size - 1;
    const int one = 1;
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_setsockopt (socket, ZMQ_MAXMSGSIZE, &limit, sizeof limit));
    TEST_ASSERT_FAILURE_ERRNO (
      EINVAL, zmq_setsockopt (socket, ZMQ_CRYPT_SERVER, &one, sizeof one));
    expect_int (socket, ZMQ_MECHANISM, ZMQ_NULL);
    test_context_socket_close (socket);
}

void test_keypair ()
{
    char public_key[z85_public_key_size];
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_crypt_xwing_public (public_key, client_keys.secret_key2));
    TEST_ASSERT_EQUAL_STRING (client_keys.public_key2, public_key);
    TEST_ASSERT_FAILURE_ERRNO (EINVAL,
                               zmq_crypt_xwing_public (public_key, "short"));
    TEST_ASSERT_FAILURE_ERRNO (
      EINVAL, zmq_crypt_xwing_public (public_key, client_keys.public_key2));
}

//  zmq_bind and zmq_connect must fail if the keys are not complete, or do not
//  match, for a client and for a server.

struct key_case_t
{
    bool as_server;
    const char *public_key;
    const char *secret_key;
    const char *server_key;
    bool valid;
};

void test_key_validation ()
{
    const char *const pk = client_keys.public_key2;
    const char *const sk = client_keys.secret_key2;
    const char *const other = other_keys.public_key2;
    const char *const srv = server_keys.public_key2;
    //  ML-KEM requires that all coefficients are smaller than 3329
    std::string invalid;
    while (invalid.size () < z85_public_key_size - 1)
        invalid += "%nSc0"; //  0xffffffff

    const key_case_t cases[] = {
      {true, NULL, sk, NULL, true},
      {true, pk, sk, NULL, true},
      {true, pk, NULL, NULL, false},
      {true, other, sk, NULL, false},
      {true, NULL, NULL, srv, false},
      {false, NULL, NULL, srv, true},
      {false, NULL, sk, srv, true},
      {false, pk, sk, srv, true},
      {false, pk, NULL, srv, false},
      {false, other, sk, srv, false},
      {false, pk, sk, NULL, false},
      {false, NULL, sk, NULL, false},
      {false, pk, NULL, NULL, false},
      {false, NULL, NULL, invalid.c_str (), false},
    };

    //  The result must be the same if there are valid CURVE keys, and must not
    //  depend on the order in which the options are set.
    for (int variant = 0; variant < 3; ++variant) {
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
            const key_case_t &c = cases[i];
            void *socket = test_context_socket (ZMQ_DEALER);
            set_int (socket, ZMQ_LINGER, 0);
            if (variant == 1) {
                set_string (socket, ZMQ_CURVE_SERVERKEY,
                            server_keys.public_key);
                set_string (socket, ZMQ_CURVE_PUBLICKEY,
                            client_keys.public_key);
                set_string (socket, ZMQ_CURVE_SECRETKEY,
                            client_keys.secret_key);
            }
            if (c.public_key)
                set_string (socket, ZMQ_CRYPT_XWING_PUBLICKEY, c.public_key);
            if (c.server_key)
                set_string (socket, ZMQ_CRYPT_XWING_SERVERKEY, c.server_key);
            if (c.secret_key)
                set_string (socket, ZMQ_CRYPT_XWING_SECRETKEY, c.secret_key);
            if (variant == 2) {
                set_string (socket, ZMQ_CURVE_SERVERKEY,
                            server_keys.public_key);
                set_string (socket, ZMQ_CURVE_PUBLICKEY,
                            client_keys.public_key);
                set_string (socket, ZMQ_CURVE_SECRETKEY,
                            client_keys.secret_key);
            }
            //  Both options set the role of the socket
            set_int (socket, i % 2 == 0 ? ZMQ_CRYPT_SERVER : ZMQ_CURVE_SERVER,
                     c.as_server ? 1 : 0);

            char message[64];
            snprintf (message, sizeof message, "variant %d case %d", variant,
                      static_cast<int> (i));
            int rc = zmq_bind (socket, "tcp://127.0.0.1:*");
            TEST_ASSERT_EQUAL_INT_MESSAGE (c.valid ? 0 : -1, rc, message);
            if (!c.valid)
                TEST_ASSERT_EQUAL_INT_MESSAGE (EINVAL, errno, message);
            rc = zmq_connect (socket, "tcp://127.0.0.1:1");
            TEST_ASSERT_EQUAL_INT_MESSAGE (c.valid ? 0 : -1, rc, message);
            if (!c.valid)
                TEST_ASSERT_EQUAL_INT_MESSAGE (EINVAL, errno, message);
            test_context_socket_close_zero_linger (socket);
        }
    }
}

//  Negotiation

static void test_success (int server_, int client_, int mechanism_)
{
    pair_t pair (server_, client_);
    pair.bind ();
    pair.connect ();
    pair.expect_success (mechanism_);
    pair.close ();
}

//  Both peers detect the error at the same time. The one that is slower may
//  find that the connection is already closed.
static void expect_error (const pair_t &pair_, int error_)
{
    int errors = 0;
    for (int i = 0; i < 100 && errors == 0; ++i) {
        void *const monitors[] = {pair_.server_mon, pair_.client_mon};
        for (int j = 0; j < 2; ++j) {
            int value = 0;
            const int event =
              get_monitor_event_with_timeout (monitors[j], &value, NULL, 50);
            TEST_ASSERT_NOT_EQUAL (ZMQ_EVENT_HANDSHAKE_SUCCEEDED, event);
            if (event == ZMQ_EVENT_HANDSHAKE_FAILED_PROTOCOL && value == error_)
                ++errors;
        }
    }
    TEST_ASSERT_GREATER_THAN_INT (0, errors);
}

static void test_mismatch (int server_, int client_)
{
    pair_t pair (server_, client_);
    pair.bind ();
    pair.connect ();
    expect_error (pair, ZMQ_PROTOCOL_ERROR_ZMTP_MECHANISM_MISMATCH);
    pair.close ();
}

void test_crypt ()
{
    test_success (crypt_key, crypt_key, ZMQ_CRYPT);
}

void test_crypt_anonymous ()
{
    test_success (crypt_key, crypt_key | anonymous, ZMQ_CRYPT);
}

void test_both_mechanisms ()
{
    test_success (curve_key | crypt_key, curve_key | crypt_key, ZMQ_CRYPT);
    test_success (curve_key | crypt_key, curve_key | crypt_key | anonymous,
                  ZMQ_CRYPT);
    test_success (curve_key | crypt_key, crypt_key, ZMQ_CRYPT);
    test_success (crypt_key, curve_key | crypt_key, ZMQ_CRYPT);
}

void test_fallback ()
{
    test_success (curve_key | crypt_key, curve_key, ZMQ_CURVE);
    test_success (curve_key, curve_key | crypt_key, ZMQ_CURVE);
    test_success (curve_key, curve_key, ZMQ_CURVE);
}

void test_no_fallback ()
{
    test_mismatch (crypt_key, curve_key);
    test_mismatch (curve_key, crypt_key);
}

//  A client with incomplete CURVE keys must not fall back to CURVE
void test_incomplete_curve_keys ()
{
    pair_t pair (curve_key, crypt_key);
    set_string (pair.client, ZMQ_CURVE_SERVERKEY, server_keys.public_key);
    pair.bind ();
    pair.connect ();
    expect_error (pair, ZMQ_PROTOCOL_ERROR_ZMTP_MECHANISM_MISMATCH);
    pair.close ();
}

void test_null_client ()
{
    test_mismatch (crypt_key, 0);
    test_mismatch (curve_key | crypt_key, 0);
}

//  Two servers wait for each other, until the handshake times out
void test_two_servers ()
{
    pair_t pair (crypt_key, 0);
    configure_server (pair.client, crypt_key);
    set_int (pair.server, ZMQ_HANDSHAKE_IVL, 200);
    set_int (pair.client, ZMQ_HANDSHAKE_IVL, 200);
    pair.bind ();
    pair.connect ();
    int event;
    do {
        event =
          get_monitor_event_with_timeout (pair.server_mon, NULL, NULL, 5000);
        TEST_ASSERT_NOT_EQUAL (-1, event);
        TEST_ASSERT_NOT_EQUAL (ZMQ_EVENT_HANDSHAKE_SUCCEEDED, event);
    } while (event != ZMQ_EVENT_HANDSHAKE_FAILED_NO_DETAIL);
    pair.close ();
}

void test_two_clients ()
{
    pair_t pair (0, crypt_key);
    set_int (pair.server, ZMQ_CURVE_SERVER, 0);
    configure_client (pair.server, crypt_key);
    pair.bind ();
    pair.connect ();
    expect_error (pair, ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);
    pair.close ();
}

void test_wrong_server_key ()
{
    pair_t pair (crypt_key, crypt_key);
    set_string (pair.client, ZMQ_CRYPT_XWING_SERVERKEY, other_keys.public_key2);
    pair.bind ();
    pair.connect ();
    expect_event (pair.server_mon, ZMQ_EVENT_HANDSHAKE_FAILED_PROTOCOL,
                  ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);
    pair.close ();
}

//  Messages

static int set_max_msg_size (void *socket_, int64_t size_)
{
    return zmq_setsockopt (socket_, ZMQ_MAXMSGSIZE, &size_, sizeof size_);
}

static void expect_max_msg_size (void *socket_, int64_t expected_)
{
    int64_t value = 0;
    size_t size = sizeof value;
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_getsockopt (socket_, ZMQ_MAXMSGSIZE, &value, &size));
    TEST_ASSERT_EQUAL_INT64 (expected_, value);
}

void test_max_msg_size_option ()
{
    const struct
    {
        int option;
        const char *key;
    } options[] = {{ZMQ_CRYPT_XWING_PUBLICKEY, client_keys.public_key2},
                   {ZMQ_CRYPT_XWING_SECRETKEY, client_keys.secret_key2},
                   {ZMQ_CRYPT_XWING_SERVERKEY, server_keys.public_key2}};
    for (size_t i = 0; i < sizeof options / sizeof options[0]; ++i) {
        const int option = options[i].option;
        const char *const key = options[i].key;
        const size_t key_size = strlen (key) + 1;
        char received[z85_public_key_size];
        size_t received_size = key_size;

        //  The key first
        void *socket = test_context_socket (ZMQ_DEALER);
        set_string (socket, option, key);
        TEST_ASSERT_FAILURE_ERRNO (EINVAL, set_max_msg_size (socket, 0));
        TEST_ASSERT_FAILURE_ERRNO (
          EINVAL, set_max_msg_size (socket, min_max_msg_size - 1));
        expect_max_msg_size (socket, -1);
        TEST_ASSERT_SUCCESS_ERRNO (set_max_msg_size (socket, min_max_msg_size));
        expect_max_msg_size (socket, min_max_msg_size);
        TEST_ASSERT_SUCCESS_ERRNO (set_max_msg_size (socket, -1));
        expect_max_msg_size (socket, -1);
        test_context_socket_close (socket);

        //  The limit first
        socket = test_context_socket (ZMQ_DEALER);
        TEST_ASSERT_SUCCESS_ERRNO (
          set_max_msg_size (socket, min_max_msg_size - 1));
        TEST_ASSERT_FAILURE_ERRNO (
          EINVAL, zmq_setsockopt (socket, option, key, key_size));
        TEST_ASSERT_FAILURE_ERRNO (
          EINVAL, zmq_getsockopt (socket, option, received, &received_size));
        //  CURVE is not affected, also after CRYPT was refused
        set_string (socket, ZMQ_CURVE_SECRETKEY, client_keys.secret_key);
        TEST_ASSERT_SUCCESS_ERRNO (set_max_msg_size (socket, 1000));
        TEST_ASSERT_SUCCESS_ERRNO (set_max_msg_size (socket, min_max_msg_size));
        set_string (socket, option, key);
        test_context_socket_close (socket);
    }
}

void test_max_msg_size ()
{
    const int mechanisms[] = {crypt_key, curve_key | crypt_key};
    for (int i = 0; i < 2; ++i) {
        pair_t pair (mechanisms[i], mechanisms[1 - i]);
        TEST_ASSERT_SUCCESS_ERRNO (
          set_max_msg_size (pair.server, min_max_msg_size));
        TEST_ASSERT_SUCCESS_ERRNO (
          set_max_msg_size (pair.client, min_max_msg_size));
        pair.bind ();
        pair.connect ();
        //  The smallest limit is enough for the handshake
        pair.expect_success (ZMQ_CRYPT);
        const std::string large (min_max_msg_size, 'x');
        send_string_expect_success (pair.client, large.c_str (), 0);
        expect_no_message (pair.server);
        pair.close ();
    }
}

static void expect_large_message (void *socket_, const std::string &expected_)
{
    std::string received (expected_.size () + 1, 0);
    TEST_ASSERT_EQUAL_INT (
      expected_.size (), zmq_recv (socket_, &received[0], received.size (), 0));
    TEST_ASSERT_EQUAL_MEMORY (expected_.data (), received.data (),
                              expected_.size ());
}

void test_large_messages ()
{
    pair_t pair (crypt_key, crypt_key);
    pair.bind ();
    pair.connect ();
    pair.expect_success (ZMQ_CRYPT);
    std::string text;
    for (int i = 0; i < 20; ++i) {
        text.assign (1 << i, static_cast<char> ('a' + i));
        send_string_expect_success (pair.client, text.c_str (),
                                    i % 2 == 0 ? ZMQ_SNDMORE : 0);
        send_string_expect_success (pair.server, text.c_str (), 0);
    }
    for (int i = 0; i < 20; ++i) {
        text.assign (1 << i, static_cast<char> ('a' + i));
        expect_large_message (pair.server, text);
        expect_large_message (pair.client, text);
    }
    pair.close ();
}

static void test_pub_sub (int pub_, int sub_)
{
    char endpoint[MAX_SOCKET_STRING];
    void *pub = test_context_socket (ZMQ_XPUB);
    void *sub = test_context_socket (ZMQ_SUB);
    configure_server (pub, pub_);
    configure_client (sub, sub_);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_setsockopt (sub, ZMQ_SUBSCRIBE, "A", 1));
    bind_loopback_ipv4 (pub, endpoint, sizeof endpoint);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_connect (sub, endpoint));
    recv_string_expect_success (pub, "\1A", 0);
    send_string_expect_success (pub, "B", 0);
    send_string_expect_success (pub, "A", 0);
    recv_string_expect_success (sub, "A", 0);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_setsockopt (sub, ZMQ_UNSUBSCRIBE, "A", 1));
    char buffer[2];
    TEST_ASSERT_EQUAL_INT (2, zmq_recv (pub, buffer, 2, 0));
    TEST_ASSERT_EQUAL_INT (0, buffer[0]);
    test_context_socket_close_zero_linger (sub);
    test_context_socket_close_zero_linger (pub);
}

void test_pub_sub_all ()
{
    test_pub_sub (crypt_key, crypt_key);
    test_pub_sub (curve_key | crypt_key, curve_key);
    test_pub_sub (curve_key, curve_key | crypt_key);
}

void test_heartbeat ()
{
    pair_t pair (crypt_key, crypt_key);
    set_int (pair.client, ZMQ_HEARTBEAT_IVL, 20);
    set_int (pair.server, ZMQ_HEARTBEAT_IVL, 20);
    pair.bind ();
    pair.connect ();
    pair.expect_success (ZMQ_CRYPT);
    msleep (short_timeout);
    bounce (pair.server, pair.client);
    TEST_ASSERT_EQUAL_INT (
      -1, get_monitor_event_with_timeout (pair.server_mon, NULL, NULL, 50));
    pair.close ();
}

//  ZAP

static const char *zap_status;
static std::string zap_suite;
static std::string zap_credential;

static void zap_handler (void *socket_)
{
    void *const handler = socket_;
    char data[2048];
    const char *status = zap_status;
    while (true) {
        std::string request_id;
        std::string mechanism;
        int more = 1;
        for (int i = 0; more; ++i) {
            const int size = zmq_recv (handler, data, sizeof data, 0);
            if (size < 0)
                return;
            if (i == 0 && size == 4 && memcmp (data, "STOP", 4) == 0) {
                zmq_send (handler, "", 0, 0);
                return;
            }
            if (i == 1)
                request_id.assign (data, size);
            if (i == 5)
                mechanism.assign (data, size);
            if (i == 6)
                zap_suite.assign (data, size);
            if (i == 7)
                zap_credential.assign (data, size);
            size_t more_size = sizeof more;
            zmq_getsockopt (handler, ZMQ_RCVMORE, &more, &more_size);
            assert (more || i == 7);
        }
        assert (mechanism == "CRYPT");
        zmq_send (handler, "1.0", 3, ZMQ_SNDMORE);
        zmq_send (handler, request_id.data (), request_id.size (), ZMQ_SNDMORE);
        zmq_send (handler, status, 3, ZMQ_SNDMORE);
        if (status[3] != '\0')
            status += 3;
        zmq_send (handler, "", 0, ZMQ_SNDMORE);
        zmq_send (handler, "user", 4, ZMQ_SNDMORE);
        zmq_send (handler, "", 0, 0);
    }
}

static void stop_zap_handler (void *handler_, void *thread_)
{
    void *control = test_context_socket (ZMQ_REQ);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_connect (control, "inproc://zeromq.zap.01"));
    send_string_expect_success (control, "STOP", 0);
    recv_string_expect_success (control, "", 0);
    zmq_threadclose (thread_);
    test_context_socket_close_zero_linger (control);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_unbind (handler_, "inproc://zeromq.zap.01"));
    test_context_socket_close_zero_linger (handler_);
}

static void
test_zap_status (int client_, const char *status_, int event_, int value_)
{
    void *handler = test_context_socket (ZMQ_REP);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_bind (handler, "inproc://zeromq.zap.01"));
    zap_status = status_;
    void *thread = zmq_threadstart (&zap_handler, handler);

    pair_t pair (crypt_key, client_);
    set_string (pair.server, ZMQ_ZAP_DOMAIN, "TEST");
    pair.bind ();
    pair.connect ();
    if (event_ == ZMQ_EVENT_HANDSHAKE_SUCCEEDED)
        pair.expect_success (ZMQ_CRYPT);
    else {
        //  This fails if the client was already refused
        zmq_send (pair.client, "x", 1, ZMQ_DONTWAIT);
        expect_event (pair.server_mon, event_, value_);
        //  Only 400 is reported to the client, after 300 and 500 it can retry
        if (value_ != 400)
            expect_event (pair.client_mon, ZMQ_EVENT_HANDSHAKE_FAILED_NO_DETAIL,
                          EPIPE);
        else
            expect_event (pair.client_mon, event_, value_);
        expect_no_message (pair.server);
    }
    pair.close ();
    stop_zap_handler (handler, thread);

    TEST_ASSERT_EQUAL_STRING ("XWING-KEY", zap_suite.c_str ());
    uint8_t expected[public_key_size];
    zmq_z85_decode (expected, client_keys.public_key2);
    if (client_ & anonymous)
        TEST_ASSERT_EQUAL_INT (0, zap_credential.size ());
    else {
        TEST_ASSERT_EQUAL_INT (public_key_size, zap_credential.size ());
        TEST_ASSERT_EQUAL_MEMORY (expected, zap_credential.data (),
                                  public_key_size);
    }
}

void test_zap ()
{
    const int mechanisms[] = {crypt_key, crypt_key | anonymous};
    for (int i = 0; i < 2; ++i) {
        test_zap_status (mechanisms[i], "200", ZMQ_EVENT_HANDSHAKE_SUCCEEDED,
                         ZMQ_CRYPT);
        test_zap_status (mechanisms[i], "300", ZMQ_EVENT_HANDSHAKE_FAILED_AUTH,
                         300);
        test_zap_status (mechanisms[i], "400", ZMQ_EVENT_HANDSHAKE_FAILED_AUTH,
                         400);
        test_zap_status (mechanisms[i], "500", ZMQ_EVENT_HANDSHAKE_FAILED_AUTH,
                         500);
    }
}

//  A client can connect once the handler works again
static void test_zap_retry (const char *status_)
{
    void *handler = test_context_socket (ZMQ_REP);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_bind (handler, "inproc://zeromq.zap.01"));
    zap_status = status_;
    void *thread = zmq_threadstart (&zap_handler, handler);

    pair_t pair (crypt_key, crypt_key);
    set_string (pair.server, ZMQ_ZAP_DOMAIN, "TEST");
    pair.bind ();
    pair.connect ();
    expect_event (pair.client_mon, ZMQ_EVENT_HANDSHAKE_FAILED_NO_DETAIL, EPIPE);
    expect_event (pair.client_mon, ZMQ_EVENT_HANDSHAKE_SUCCEEDED, ZMQ_CRYPT);
    bounce (pair.server, pair.client);
    pair.close ();
    stop_zap_handler (handler, thread);
}

void test_zap_temporary_error ()
{
    test_zap_retry ("300200");
}

void test_zap_internal_error ()
{
    test_zap_retry ("500200");
}

//  An attacker between the client and the server

struct modification_t
{
    bool to_server;
    size_t offset;
    //  The new value, or -1 to flip a bit
    int value;
};

struct proxy_t
{
    fd_t listener;
    char server_endpoint[MAX_SOCKET_STRING];
    modification_t modifications[2];
    size_t count;
    //  What to remove from the data sent to the server
    size_t removed_offset;
    size_t removed_size;
    void *stop;
};

//  Static, so that a failed assertion does not invalidate it for the thread
static proxy_t proxy;
static void *proxy_thread;

static bool forward (fd_t from_, fd_t to_, size_t *offset_)
{
    char data[4096];
    const int size = static_cast<int> (recv (from_, data, sizeof data, 0));
    if (size <= 0)
        return false;
    for (size_t i = 0; i < proxy.count; ++i) {
        const modification_t &m = proxy.modifications[i];
        //  offset_ belongs to the direction we are forwarding
        if (m.to_server == (offset_[1] == 1) && m.offset >= offset_[0]
            && m.offset < offset_[0] + size) {
            char &octet = data[m.offset - offset_[0]];
            octet = static_cast<char> (m.value < 0 ? octet ^ 1 : m.value);
        }
    }
    int kept = 0;
    for (int i = 0; i < size; ++i) {
        const size_t offset = offset_[0] + i;
        if (offset_[1] == 0 || offset < proxy.removed_offset
            || offset >= proxy.removed_offset + proxy.removed_size)
            data[kept++] = data[i];
    }
    offset_[0] += size;
    return kept == 0 || send (to_, data, kept, 0) == kept;
}

static void run_proxy (void *)
{
    while (!zmq_atomic_counter_value (proxy.stop)) {
        zmq_pollitem_t listen_item = {NULL, proxy.listener, ZMQ_POLLIN, 0};
        if (zmq_poll (&listen_item, 1, 20) <= 0)
            continue;
        const fd_t client = accept (proxy.listener, NULL, NULL);
        const fd_t server = connect_socket (proxy.server_endpoint);
        size_t to_server[2] = {0, 1};
        size_t to_client[2] = {0, 0};
        bool open = true;
        while (open && !zmq_atomic_counter_value (proxy.stop)) {
            zmq_pollitem_t items[] = {{NULL, client, ZMQ_POLLIN, 0},
                                      {NULL, server, ZMQ_POLLIN, 0}};
            if (zmq_poll (items, 2, 20) <= 0)
                continue;
            if (items[0].revents)
                open = forward (client, server, to_server);
            if (open && items[1].revents)
                open = forward (server, client, to_client);
        }
        closesocket (client);
        closesocket (server);
    }
}

static void start_proxy (pair_t *pair_)
{
    char endpoint[MAX_SOCKET_STRING];
    strcpy (proxy.server_endpoint, pair_->endpoint);
    proxy.stop = zmq_atomic_counter_new ();
    proxy.listener = bind_socket_resolve_port ("127.0.0.1", "0", endpoint);
    TEST_ASSERT_SUCCESS_RAW_ERRNO (listen (proxy.listener, 5));
    proxy_thread = zmq_threadstart (&run_proxy, NULL);
    pair_->connect (endpoint);
}

static void stop_proxy ()
{
    if (!proxy_thread)
        return;
    zmq_atomic_counter_inc (proxy.stop);
    zmq_threadclose (proxy_thread);
    proxy_thread = NULL;
    zmq_atomic_counter_destroy (&proxy.stop);
    closesocket (proxy.listener);
}

const size_t minor_offset = 11;
const size_t greeting_size = 64;

//  The frames that the peers send during the handshake. A frame has a 2 octet
//  header, or 9 octets if the command is larger than 255 octets.
const size_t offer_frame_size = 2 + 26;
const size_t select_frame_size = 2 + 26;
const size_t hello_frame_size = 9 + 3574;
//  This has the Socket-Type and an empty Identity
const size_t initiate_frame_size = 2 + 60;

//  Waits for the first failed handshake, and reads all events that are already
//  available. Fails if a handshake succeeds.
static int count_failures (const pair_t &pair_, int timeout_)
{
    int failures = 0;
    zmq_pollitem_t items[] = {{pair_.server_mon, 0, ZMQ_POLLIN, 0},
                              {pair_.client_mon, 0, ZMQ_POLLIN, 0}};
    while (zmq_poll (items, 2, failures == 0 ? timeout_ : 0) > 0)
        for (int i = 0; i < 2; ++i)
            if (items[i].revents) {
                TEST_ASSERT_NOT_EQUAL (
                  ZMQ_EVENT_HANDSHAKE_SUCCEEDED,
                  get_monitor_event (items[i].socket, NULL, NULL));
                ++failures;
            }
    return failures;
}

static void
expect_attack_fails (int server_, int client_, const proxy_t &attack_)
{
    pair_t pair (server_, client_);
    //  The client must not retry too often while we wait
    set_int (pair.client, ZMQ_RECONNECT_IVL, 100);
    pair.bind ();
    proxy = attack_;
    start_proxy (&pair);
    //  This fails if the client already gave up
    zmq_send (pair.client, "secret", 6, ZMQ_DONTWAIT);

    //  Neither peer may consider the connection to be established
    int failures = count_failures (pair, 5000);
    TEST_ASSERT_GREATER_THAN_INT (0, failures);
    expect_no_message (pair.server);
    count_failures (pair, 50);

    //  Stop the proxy first, since it connects to the server
    stop_proxy ();
    pair.close ();
}

void test_proxy_without_attack ()
{
    pair_t pair (curve_key | crypt_key, curve_key | crypt_key);
    pair.bind ();
    proxy = proxy_t ();
    start_proxy (&pair);
    pair.expect_success (ZMQ_CRYPT);
    stop_proxy ();
    pair.close ();
}

//  An attacker cannot force the use of CURVE if one of the peers has no CURVE
//  keys.
void test_downgrade ()
{
    for (int minor = 0; minor < 2; ++minor) {
        proxy_t attack = proxy_t ();
        attack.modifications[0].to_server = true;
        attack.modifications[0].offset = minor_offset;
        attack.modifications[0].value = minor;
        attack.modifications[1].to_server = false;
        attack.modifications[1].offset = minor_offset;
        attack.modifications[1].value = minor;
        attack.count = 2;
        expect_attack_fails (crypt_key, curve_key | crypt_key, attack);
        expect_attack_fails (curve_key | crypt_key, crypt_key, attack);
    }
}

//  If both peers have CURVE keys the attacker can make them use CURVE, but the
//  server detects this before a message is sent.
void test_downgrade_to_curve ()
{
    for (int minor = 0; minor < 2; ++minor) {
        pair_t pair (curve_key | crypt_key, curve_key | crypt_key);
        set_int (pair.client, ZMQ_RECONNECT_IVL, 100);
        pair.bind ();
        proxy = proxy_t ();
        proxy.modifications[0].to_server = true;
        proxy.modifications[0].offset = minor_offset;
        proxy.modifications[0].value = minor;
        proxy.modifications[1].to_server = false;
        proxy.modifications[1].offset = minor_offset;
        proxy.modifications[1].value = minor;
        proxy.count = 2;
        start_proxy (&pair);
        zmq_send (pair.client, "secret", 6, ZMQ_DONTWAIT);
        expect_event (pair.server_mon, ZMQ_EVENT_HANDSHAKE_FAILED_PROTOCOL,
                      ZMQ_PROTOCOL_ERROR_ZMTP_MECHANISM_MISMATCH);
        expect_no_message (pair.server);
        stop_proxy ();
        pair.close ();
    }
}

void test_tampering ()
{
    //  Every command of the handshake, and a reserved octet in the greeting
    const size_t hello = greeting_size + offer_frame_size;
    const size_t welcome = greeting_size + select_frame_size;
    const struct
    {
        bool to_server;
        size_t offset;
    } cases[] = {{true, greeting_size - 1},
                 {false, greeting_size - 1},
                 //  The names of the property and of the suite
                 {true, greeting_size + 2 + 8},
                 {true, hello - 1},
                 {false, greeting_size + 2 + 9},
                 {false, welcome - 1},
                 //  HELLO and WELCOME
                 {true, hello + 9 + 100},
                 {true, hello + 9 + 1300},
                 {true, hello + hello_frame_size - 1},
                 {false, welcome + 9 + 100},
                 {false, welcome + 9 + 2000},
                 //  INITIATE
                 {true, hello + hello_frame_size + 2 + 20}};
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        proxy_t attack = proxy_t ();
        attack.modifications[0].to_server = cases[i].to_server;
        attack.modifications[0].offset = cases[i].offset;
        attack.modifications[0].value = -1;
        attack.count = 1;
        expect_attack_fails (crypt_key, crypt_key, attack);
    }
}

//  The server notices if an attacker removes a MESSAGE command.
void test_removed_message ()
{
    //  Everything the client sends before its first message
    const size_t handshake_size =
      greeting_size + offer_frame_size + hello_frame_size + initiate_frame_size;
    //  Frame header, command name, MAC, flags, and one octet of data
    const size_t message_size = 2 + 8 + 16 + 1 + 1;

    pair_t pair (crypt_key, crypt_key);
    pair.bind ();
    proxy = proxy_t ();
    proxy.removed_offset = handshake_size + message_size;
    proxy.removed_size = message_size;
    start_proxy (&pair);
    expect_event (pair.server_mon, ZMQ_EVENT_HANDSHAKE_SUCCEEDED, ZMQ_CRYPT);
    send_string_expect_success (pair.client, "1", 0);
    send_string_expect_success (pair.client, "2", 0);
    send_string_expect_success (pair.client, "3", 0);
    recv_string_expect_success (pair.server, "1", 0);
    expect_event (pair.server_mon, ZMQ_EVENT_HANDSHAKE_FAILED_PROTOCOL,
                  ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);
    expect_no_message (pair.server);
    stop_proxy ();
    pair.close ();
}

//  A ZMTP/3.0 peer differs from a ZMTP/3.1 peer in how it sends subscriptions.
//  The proxy makes the client look like an older one.
void test_fallback_to_3_0 ()
{
    pair_t pair (curve_key | crypt_key, curve_key);
    pair.bind ();
    proxy = proxy_t ();
    proxy.modifications[0].to_server = true;
    proxy.modifications[0].offset = minor_offset;
    proxy.modifications[0].value = 0;
    proxy.count = 1;
    start_proxy (&pair);
    pair.expect_success (ZMQ_CURVE);
    stop_proxy ();
    pair.close ();
}

static bool is_readable (fd_t fd_, int timeout_ms_)
{
    fd_set fds;
    FD_ZERO (&fds);
    FD_SET (fd_, &fds);
    struct timeval timeout;
    timeout.tv_sec = timeout_ms_ / 1000;
    timeout.tv_usec = timeout_ms_ % 1000 * 1000;
    return select (static_cast<int> (fd_) + 1, &fds, NULL, NULL, &timeout) == 1;
}

static void receive (fd_t fd_, char *data_, size_t size_)
{
    for (size_t received = 0; received < size_;) {
        TEST_ASSERT_TRUE (is_readable (fd_, 5000));
        const int rc = static_cast<int> (
          recv (fd_, data_ + received, static_cast<int> (size_ - received), 0));
        TEST_ASSERT_GREATER_THAN_INT (0, rc);
        received += rc;
    }
}

struct greeting_case_t
{
    int mechanisms;
    char major, minor;
    char expected_minor;
    const char *expected_mechanism;
};

//  A peer sends its minor version number without waiting for the other one. If
//  it has CRYPT keys, it sends its mechanism only when it knows the version of
//  the other peer.
void test_greeting ()
{
    const greeting_case_t cases[] = {
      {curve_key, 3, 0, 1, "CURVE"},
      {curve_key, 3, 2, 1, "CURVE"},
      {crypt_key, 3, 1, 2, "CRYPT"},
      {crypt_key, 3, 2, 2, "CRYPT"},
      {curve_key | crypt_key, 3, 0, 2, "CURVE"},
      {curve_key | crypt_key, 3, 1, 2, "CURVE"},
      {curve_key | crypt_key, 3, 2, 2, "CRYPT"},
      {curve_key | crypt_key, 3, 3, 2, "CRYPT"},
      {curve_key | crypt_key, 4, 0, 2, "CRYPT"},
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        const greeting_case_t &c = cases[i];
        char message[64];
        snprintf (message, sizeof message, "case %d", static_cast<int> (i));

        pair_t pair (c.mechanisms, c.mechanisms);
        pair.bind ();
        const fd_t s = connect_socket (pair.endpoint);
        const char version[] = {'\xff', 0, 0,      0,      0,       0,
                                0,      0, '\x01', '\x7f', c.major, c.minor};
        send (s, version, minor_offset, 0);

        char greeting[greeting_size];
        receive (s, greeting, minor_offset + 1);
        TEST_ASSERT_EQUAL_INT_MESSAGE (c.expected_minor, greeting[minor_offset],
                                       message);
        const bool waits = c.mechanisms != curve_key;
        TEST_ASSERT_EQUAL_INT_MESSAGE (
          !waits, is_readable (s, waits ? 50 : 5000), message);

        send (s, version + minor_offset, 1, 0);
        receive (s, greeting + minor_offset + 1,
                 greeting_size - minor_offset - 1);
        TEST_ASSERT_EQUAL_STRING_MESSAGE (c.expected_mechanism,
                                          greeting + minor_offset + 1, message);

        closesocket (s);
        pair.close ();
    }
}

//  Invalid input from a raw client

void test_unencrypted_peers ()
{
    pair_t pair (curve_key | crypt_key, crypt_key);
    pair.bind ();

    //  ZMTP/1.0 greeting and message, and a ZMTP/2.0 greeting and message
    const char v1[] = "\x01\x00\x08\x00sneaky\0";
    const char v2[] = "\xff\0\0\0\0\0\0\0\x01\x7f\x01\x05\0\0\0\x06sneaky";
    const fd_t s1 = connect_socket (pair.endpoint);
    const fd_t s2 = connect_socket (pair.endpoint);
    send (s1, v1, sizeof v1 - 1, 0);
    send (s2, v2, sizeof v2 - 1, 0);
    expect_no_message (pair.server);
    closesocket (s1);
    closesocket (s2);

    //  The server must still work
    set_int (pair.server, ZMQ_RCVTIMEO, -1);
    pair.connect ();
    bounce (pair.server, pair.client);
    pair.close ();
}

static std::string raw_greeting ()
{
    std::string greeting ("\xff\0\0\0\0\0\0\0\x01\x7f\x03\x02"
                          "CRYPT",
                          17);
    greeting.resize (greeting_size);
    return greeting;
}

static std::string command (const std::string &body_)
{
    const size_t size = body_.size ();
    std::string frame;
    if (size > 255) {
        frame = std::string ("\x06\0\0\0\0\0\0", 7);
        frame += static_cast<char> (size >> 8);
    } else
        frame = "\x04";
    frame += static_cast<char> (size & 0xff);
    return frame + body_;
}

static std::string property (const std::string &name_,
                             const std::string &value_)
{
    std::string result (1, static_cast<char> (name_.size ()));
    result += name_;
    result += std::string (2, '\0');
    result += static_cast<char> (value_.size () >> 8);
    result += static_cast<char> (value_.size () & 0xff);
    return result + value_;
}

static std::string offer (const std::string &suites_)
{
    return command ("\x05OFFER" + property ("Suites", suites_));
}

static std::string select_suite (const std::string &suite_)
{
    return command ("\x06SELECT" + property ("Suite", suite_));
}

static void send_raw (fd_t fd_, const std::string &data_)
{
    TEST_ASSERT_EQUAL_INT (data_.size (),
                           send (fd_, data_.data (), data_.size (), 0));
}

static void expect_raw (fd_t fd_, const std::string &expected_)
{
    std::string received (expected_.size (), 0);
    receive (fd_, &received[0], received.size ());
    TEST_ASSERT_EQUAL_MEMORY (expected_.data (), received.data (),
                              expected_.size ());
}

static void expect_raw_greeting (fd_t fd_)
{
    char greeting[greeting_size];
    receive (fd_, greeting, sizeof greeting);
}

//  The server must close the connection without sending anything else.
static void expect_refused (const pair_t &pair_, fd_t fd_, int expected_error_)
{
    expect_event (pair_.server_mon, ZMQ_EVENT_HANDSHAKE_FAILED_PROTOCOL,
                  expected_error_);
    char buffer[1];
    TEST_ASSERT_TRUE (is_readable (fd_, 5000));
    TEST_ASSERT_LESS_OR_EQUAL_INT (0, recv (fd_, buffer, sizeof buffer, 0));
}

//  Sends a command to a server instead of OFFER
static void test_raw_offer (const std::string &frame_, int expected_error_)
{
    pair_t pair (crypt_key, crypt_key);
    pair.bind ();
    const fd_t s = connect_socket (pair.endpoint);
    send_raw (s, raw_greeting ());
    expect_raw_greeting (s);
    send_raw (s, frame_);
    expect_refused (pair, s, expected_error_);
    closesocket (s);
    pair.close ();
}

//  Sends a command to a server instead of HELLO
static void test_raw_hello (const std::string &frame_, int expected_error_)
{
    pair_t pair (crypt_key, crypt_key);
    pair.bind ();
    const fd_t s = connect_socket (pair.endpoint);
    send_raw (s, raw_greeting ());
    expect_raw_greeting (s);
    //  The server ignores suites that it does not know
    send_raw (s, offer ("OTHER,XWING-KEY"));
    expect_raw (s, select_suite ("XWING-KEY"));
    send_raw (s, frame_);
    expect_refused (pair, s, expected_error_);
    closesocket (s);
    pair.close ();
}

void test_invalid_offer ()
{
    const int malformed = ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_UNSPECIFIED;
    const int unexpected = ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND;
    const int mismatch = ZMQ_PROTOCOL_ERROR_ZMTP_MECHANISM_MISMATCH;
    const std::string suites = property ("Suites", "XWING-KEY");

    //  No common suite
    test_raw_offer (offer ("OTHER,XWING"), mismatch);
    test_raw_offer (offer (""), mismatch);

    test_raw_offer (command ("\x05OFFER"), malformed);
    test_raw_offer (command ("\x05OFFER" + suites + suites), malformed);
    test_raw_offer (command ("\x05OFFER" + suites + "x"), malformed);
    test_raw_offer (
      command ("\x05OFFER" + suites + property ("X", std::string (4096, 'x'))),
      malformed);

    //  HELLO without a negotiation
    test_raw_offer (command ("\x05HELLO" + std::string (2352, 'x')),
                    unexpected);
}

void test_invalid_hello ()
{
    const std::string prefix = "\x05HELLO";
    test_raw_hello (command (prefix),
                    ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_HELLO);
    test_raw_hello (command (prefix + std::string (1000, 'x')),
                    ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_HELLO);
    test_raw_hello (command (prefix + std::string (2353, 'x')),
                    ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_HELLO);
    test_raw_hello (command (prefix + std::string (2352, 'x')),
                    ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);
    test_raw_hello (command ("\x08INITIATE" + std::string (100, 'x')),
                    ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);
    test_raw_hello (offer ("XWING-KEY"),
                    ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);
}

#ifdef ZMQ_BUILD_DRAFT_API
//  INITIATE and READY are refused if they hold too much metadata, since the
//  peer is not authenticated when we open them.
void test_large_handshake_command ()
{
    const std::string metadata = "X-Large:" + std::string (65536, 'x');
    for (int i = 0; i < 2; ++i) {
        pair_t pair (crypt_key, crypt_key);
        TEST_ASSERT_SUCCESS_ERRNO (
          zmq_setsockopt (i == 0 ? pair.client : pair.server, ZMQ_METADATA,
                          metadata.data (), metadata.size ()));
        pair.bind ();
        pair.connect ();
        if (i == 0)
            expect_event (pair.server_mon, ZMQ_EVENT_HANDSHAKE_FAILED_PROTOCOL,
                          ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_INITIATE);
        else
            expect_event (pair.client_mon, ZMQ_EVENT_HANDSHAKE_FAILED_PROTOCOL,
                          ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_READY);
        pair.close ();
    }
}
#endif

//  Sends data to a client after its OFFER command
static void test_raw_server (const std::string &data_, int expected_error_)
{
    char endpoint[MAX_SOCKET_STRING];
    const fd_t listener = bind_socket_resolve_port ("127.0.0.1", "0", endpoint);
    TEST_ASSERT_SUCCESS_RAW_ERRNO (listen (listener, 1));
    pair_t pair (crypt_key, crypt_key);
    pair.connect (endpoint);
    const fd_t s = accept (listener, NULL, NULL);
    send_raw (s, raw_greeting ());
    expect_raw_greeting (s);
    expect_raw (s, offer ("XWING-KEY"));
    send_raw (s, data_);
    expect_event (pair.client_mon, ZMQ_EVENT_HANDSHAKE_FAILED_PROTOCOL,
                  expected_error_);
    closesocket (s);
    closesocket (listener);
    pair.close ();
}

void test_invalid_select ()
{
    const int malformed = ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_UNSPECIFIED;
    const std::string suite = property ("Suite", "XWING-KEY");

    //  The client did not offer these
    test_raw_server (select_suite ("OTHER"),
                     ZMQ_PROTOCOL_ERROR_ZMTP_MECHANISM_MISMATCH);
    test_raw_server (select_suite ("XWING-KEY,OTHER"),
                     ZMQ_PROTOCOL_ERROR_ZMTP_MECHANISM_MISMATCH);

    test_raw_server (command ("\x06SELECT"), malformed);
    test_raw_server (command ("\x06SELECT" + suite + suite), malformed);
    test_raw_server (
      command ("\x06SELECT" + suite + property ("X", std::string (4096, 'x'))),
      malformed);
}

//  An attacker cannot make a client give up by sending an ERROR command
void test_forged_error ()
{
    const std::string error = command ("\x05"
                                       "ERROR\x03"
                                       "400");
    test_raw_server (error, ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);
    test_raw_server (select_suite ("XWING-KEY") + error,
                     ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);
}

//  WebSocket supports only CURVE

void test_websocket ()
{
    if (!zmq_has ("WS"))
        TEST_IGNORE_MESSAGE ("WebSocket not available");

    void *server = test_context_socket (ZMQ_DEALER);
    void *client = test_context_socket (ZMQ_DEALER);
    configure_server (server, crypt_key);
    configure_client (client, crypt_key);
    TEST_ASSERT_FAILURE_ERRNO (ENOCOMPATPROTO,
                               zmq_bind (server, "ws://127.0.0.1:*"));
    TEST_ASSERT_FAILURE_ERRNO (ENOCOMPATPROTO,
                               zmq_connect (client, "ws://127.0.0.1:1"));

    configure_server (server, curve_key);
    configure_client (client, curve_key);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_bind (server, "ws://127.0.0.1:*"));
    char endpoint[MAX_SOCKET_STRING];
    size_t size = sizeof endpoint;
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_getsockopt (server, ZMQ_LAST_ENDPOINT, endpoint, &size));
    void *client_mon = monitor (client);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_connect (client, endpoint));
    //  The first event is for the WebSocket handshake
    int value = -1;
    TEST_ASSERT_EQUAL_INT (
      ZMQ_EVENT_HANDSHAKE_SUCCEEDED,
      get_monitor_event_with_timeout (client_mon, &value, NULL, 5000));
    TEST_ASSERT_EQUAL_INT (0, value);
    expect_event (client_mon, ZMQ_EVENT_HANDSHAKE_SUCCEEDED, ZMQ_CURVE);
    bounce (server, client);
    TEST_ASSERT_SUCCESS_ERRNO (zmq_socket_monitor (client, NULL, 0));
    test_context_socket_close_zero_linger (client);
    test_context_socket_close_zero_linger (server);
    test_context_socket_close_zero_linger (client_mon);
}

int main ()
{
    setup_test_environment ();

    UNITY_BEGIN ();
    if (zmq_has ("crypt")) {
        generate (&server_keys);
        generate (&client_keys);
        generate (&other_keys);

        RUN_TEST (test_options);
        RUN_TEST (test_server_option);
        RUN_TEST (test_keypair);
        RUN_TEST (test_key_validation);
        RUN_TEST (test_crypt);
        RUN_TEST (test_crypt_anonymous);
        RUN_TEST (test_both_mechanisms);
        RUN_TEST (test_fallback);
        RUN_TEST (test_no_fallback);
        RUN_TEST (test_incomplete_curve_keys);
        RUN_TEST (test_null_client);
        RUN_TEST (test_two_servers);
        RUN_TEST (test_two_clients);
        RUN_TEST (test_wrong_server_key);
        RUN_TEST (test_max_msg_size_option);
        RUN_TEST (test_max_msg_size);
        RUN_TEST (test_large_messages);
        RUN_TEST (test_pub_sub_all);
        RUN_TEST (test_heartbeat);
        RUN_TEST (test_zap);
        RUN_TEST (test_zap_temporary_error);
        RUN_TEST (test_zap_internal_error);
        RUN_TEST (test_proxy_without_attack);
        RUN_TEST (test_downgrade);
        RUN_TEST (test_downgrade_to_curve);
        RUN_TEST (test_tampering);
        RUN_TEST (test_removed_message);
        RUN_TEST (test_fallback_to_3_0);
        RUN_TEST (test_greeting);
        RUN_TEST (test_unencrypted_peers);
        RUN_TEST (test_invalid_offer);
        RUN_TEST (test_invalid_hello);
        RUN_TEST (test_invalid_select);
#ifdef ZMQ_BUILD_DRAFT_API
        RUN_TEST (test_large_handshake_command);
#endif
        RUN_TEST (test_forged_error);
        RUN_TEST (test_websocket);
    }
    return UNITY_END ();
}
