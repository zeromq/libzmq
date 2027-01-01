/* SPDX-License-Identifier: MPL-2.0 */

#include "precompiled.hpp"
#include "macros.hpp"

#include "curve2_client.hpp"

#ifdef ZMQ_HAVE_CURVE2

#include "err.hpp"
#include "msg.hpp"
#include "session_base.hpp"
#include "secure_allocator.hpp"

#include <vector>

static const char initiate_name[] = "\x08INITIATE";
static const size_t initiate_name_size = sizeof initiate_name - 1;

template <size_t N>
static bool
is_command (const uint8_t *msg_data_, size_t msg_size_, const char (&name_)[N])
{
    return msg_size_ >= N - 1 && memcmp (msg_data_, name_, N - 1) == 0;
}

zmq::curve2_client_t::curve2_client_t (
  session_base_t *session_,
  const options_t &options_,
  const uint8_t (&prologue_)[curve2_prologue_size]) :
    mechanism_base_t (session_, options_),
    curve_mechanism_base_t (
      session_, options_, "CurveZMQMESSAGEC", "CurveZMQMESSAGES", false),
    _state (send_hello),
    _handshake (
      prologue_,
      sizeof prologue_,
      &options_.curve2_server_key[0],
      options_.curve2_secret_key_set ? &options_.curve2_own_public_key[0]
                                     : NULL,
      options_.curve2_secret_key_set ? options_.curve2_secret_key : NULL)
{
}

zmq::curve2_client_t::~curve2_client_t ()
{
    sodium_memzero (get_writable_precom_buffer (), curve2_session_key_size);
}

int zmq::curve2_client_t::fail (int event_code_)
{
    session->get_socket ()->event_handshake_failed_protocol (
      session->get_endpoint (), event_code_);
    errno = EPROTO;
    return -1;
}

int zmq::curve2_client_t::next_handshake_command (msg_t *msg_)
{
    int rc = 0;

    switch (_state) {
        case send_hello:
            rc = produce_hello (msg_);
            if (rc == 0)
                _state = expect_welcome;
            break;
        case send_initiate:
            produce_initiate (msg_);
            _state = expect_ready;
            break;
        default:
            errno = EAGAIN;
            rc = -1;
    }
    return rc;
}

int zmq::curve2_client_t::process_handshake_command (msg_t *msg_)
{
    const uint8_t *const msg_data = static_cast<uint8_t *> (msg_->data ());
    const size_t msg_size = msg_->size ();

    int rc = 0;
    if (_state == expect_welcome
        && is_command (msg_data, msg_size, "\x07WELCOME"))
        rc = process_welcome (msg_data, msg_size);
    else if (_state == expect_ready
             && is_command (msg_data, msg_size, "\x05READY"))
        rc = process_ready (msg_data, msg_size);
    else if (_state == expect_ready
             && is_command (msg_data, msg_size,
                            "\x05"
                            "ERROR"))
        rc = process_error (msg_data, msg_size);
    else
        rc = fail (ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);

    if (rc == 0) {
        rc = msg_->close ();
        errno_assert (rc == 0);
        rc = msg_->init ();
        errno_assert (rc == 0);
    }

    return rc;
}

int zmq::curve2_client_t::encode (msg_t *msg_)
{
    zmq_assert (_state == connected);
    return curve_mechanism_base_t::encode (msg_);
}

int zmq::curve2_client_t::decode (msg_t *msg_)
{
    zmq_assert (_state == connected);
    if (!_received.is_next (static_cast<uint8_t *> (msg_->data ()),
                            msg_->size ()))
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_INVALID_SEQUENCE);
    return curve_mechanism_base_t::decode (msg_);
}

zmq::mechanism_t::status_t zmq::curve2_client_t::status () const
{
    if (_state == connected)
        return mechanism_t::ready;
    if (_state == error_received)
        return mechanism_t::error;

    return mechanism_t::handshaking;
}

int zmq::curve2_client_t::produce_hello (msg_t *msg_)
{
    int rc = msg_->init_size (_handshake.hello_size ());
    errno_assert (rc == 0);

    //  This cannot fail since the server key was validated by the socket.
    rc = _handshake.produce_hello (static_cast<uint8_t *> (msg_->data ()));
    zmq_assert (rc == 0);
    return 0;
}

int zmq::curve2_client_t::process_welcome (const uint8_t *msg_data_,
                                           size_t msg_size_)
{
    if (msg_size_ != _handshake.welcome_size ())
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_WELCOME);

    if (_handshake.process_welcome (msg_data_, msg_size_,
                                    get_writable_precom_buffer ())
        != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);

    _state = send_initiate;
    return 0;
}

void zmq::curve2_client_t::produce_initiate (msg_t *msg_)
{
    const size_t metadata_length = basic_properties_len ();
    std::vector<uint8_t, secure_allocator_t<uint8_t> > metadata (
      metadata_length);
    add_basic_properties (&metadata[0], metadata_length);

    const int rc = msg_->init_size (initiate_name_size + metadata_length
                                    + crypto_secretbox_MACBYTES);
    errno_assert (rc == 0);

    uint8_t *const initiate = static_cast<uint8_t *> (msg_->data ());
    memcpy (initiate, initiate_name, initiate_name_size);
    curve2_box (initiate + initiate_name_size, &metadata[0], metadata_length,
                "CurveZMQINITIATE", get_precom_buffer ());

    //  INITIATE uses short nonce 1, so the first MESSAGE uses 2.
    get_and_inc_nonce ();
}

int zmq::curve2_client_t::process_ready (const uint8_t *msg_data_,
                                         size_t msg_size_)
{
    const size_t name_size = 6;
    if (msg_size_ < name_size + crypto_secretbox_MACBYTES
        || msg_size_ > curve2_max_handshake_command_size)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_READY);

    std::vector<uint8_t, secure_allocator_t<uint8_t> > metadata (msg_size_);
    if (curve2_box_open (&metadata[0], msg_data_ + name_size,
                         msg_size_ - name_size, "CurveZMQREADY---",
                         get_precom_buffer ())
        != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);

    if (parse_metadata (&metadata[0],
                        msg_size_ - name_size - crypto_secretbox_MACBYTES)
        != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_INVALID_METADATA);

    _state = connected;
    return 0;
}

int zmq::curve2_client_t::process_error (const uint8_t *msg_data_,
                                         size_t msg_size_)
{
    //  The error reason is an octet for its size, and up to 255 characters
    const size_t name_size = 6;
    const size_t max_reason_size = 1 + 255;
    if (msg_size_ < name_size + crypto_secretbox_MACBYTES + 1
        || msg_size_ > name_size + crypto_secretbox_MACBYTES + max_reason_size)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_ERROR);

    uint8_t reason[max_reason_size];
    if (curve2_box_open (reason, msg_data_ + name_size, msg_size_ - name_size,
                         "CurveZMQERROR---", get_precom_buffer ())
        != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);

    const size_t reason_size =
      msg_size_ - name_size - crypto_secretbox_MACBYTES - 1;
    if (reason[0] != reason_size)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_ERROR);

    handle_error_reason (reinterpret_cast<const char *> (reason + 1),
                         reason_size);
    _state = error_received;
    return 0;
}

#endif
