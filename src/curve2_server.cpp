/* SPDX-License-Identifier: MPL-2.0 */

#include "precompiled.hpp"
#include "macros.hpp"

#include "curve2_server.hpp"

#ifdef ZMQ_HAVE_CURVE2

#include "err.hpp"
#include "msg.hpp"
#include "session_base.hpp"
#include "secure_allocator.hpp"

#include <vector>

zmq::curve2_server_t::curve2_server_t (
  session_base_t *session_,
  const std::string &peer_address_,
  const options_t &options_,
  const uint8_t (&prologue_)[curve2_prologue_size]) :
    mechanism_base_t (session_, options_),
    zap_client_common_handshake_t (
      session_, peer_address_, options_, sending_ready),
    curve_mechanism_base_t (
      session_, options_, "CurveZMQMESSAGES", "CurveZMQMESSAGEC", false),
    _handshake (prologue_,
                sizeof prologue_,
                &options_.curve2_own_public_key[0],
                options_.curve2_secret_key)
{
}

zmq::curve2_server_t::~curve2_server_t ()
{
    sodium_memzero (get_writable_precom_buffer (), curve2_session_key_size);
}

int zmq::curve2_server_t::fail (int event_code_)
{
    session->get_socket ()->event_handshake_failed_protocol (
      session->get_endpoint (), event_code_);
    errno = EPROTO;
    return -1;
}

int zmq::curve2_server_t::next_handshake_command (msg_t *msg_)
{
    switch (state) {
        case sending_welcome:
            produce_welcome (msg_);
            state = waiting_for_initiate;
            return 0;
        case sending_ready:
            produce_ready (msg_);
            state = ready;
            return 0;
        case sending_error:
            produce_error (msg_);
            state = error_sent;
            return 0;
        default:
            errno = EAGAIN;
            return -1;
    }
}

int zmq::curve2_server_t::process_handshake_command (msg_t *msg_)
{
    int rc = 0;

    switch (state) {
        case waiting_for_hello:
            rc = process_hello (msg_);
            break;
        case waiting_for_initiate:
            rc = process_initiate (msg_);
            break;
        default:
            //  The client must wait for our answer
            rc = fail (ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);
            break;
    }
    if (rc == 0) {
        rc = msg_->close ();
        errno_assert (rc == 0);
        rc = msg_->init ();
        errno_assert (rc == 0);
    }
    return rc;
}

int zmq::curve2_server_t::encode (msg_t *msg_)
{
    zmq_assert (state == ready);
    return curve_mechanism_base_t::encode (msg_);
}

int zmq::curve2_server_t::decode (msg_t *msg_)
{
    zmq_assert (state == ready);
    if (!_received.is_next (static_cast<uint8_t *> (msg_->data ()),
                            msg_->size ()))
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_INVALID_SEQUENCE);
    return curve_mechanism_base_t::decode (msg_);
}

int zmq::curve2_server_t::zap_msg_available ()
{
    const int rc = zap_client_common_handshake_t::zap_msg_available ();
    if (rc == 0 && state == error_sent) {
        //  After status code 300 or 500 we must close the connection without
        //  sending an ERROR command, so that the client can try again.
        errno = EPROTO;
        return -1;
    }
    return rc;
}

int zmq::curve2_server_t::process_hello (msg_t *msg_)
{
    int rc = check_basic_command_structure (msg_);
    if (rc == -1)
        return -1;

    const size_t size = msg_->size ();
    const uint8_t *const hello = static_cast<uint8_t *> (msg_->data ());

    if (size < 6 || memcmp (hello, "\x05HELLO", 6) != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);

    //  The version number must be 2.0
    if (!curve2_server_handshake_t::is_valid_hello_size (size) || hello[6] != 2
        || hello[7] != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_HELLO);

    if (_handshake.process_hello (hello, size, get_writable_precom_buffer ())
        != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);

    state = sending_welcome;
    return 0;
}

void zmq::curve2_server_t::produce_welcome (msg_t *msg_) const
{
    const std::vector<uint8_t> &welcome = _handshake.welcome ();
    const int rc = msg_->init_size (welcome.size ());
    errno_assert (rc == 0);
    memcpy (msg_->data (), &welcome[0], welcome.size ());
}

int zmq::curve2_server_t::process_initiate (msg_t *msg_)
{
    int rc = check_basic_command_structure (msg_);
    if (rc == -1)
        return -1;

    const size_t name_size = 9;
    const size_t size = msg_->size ();
    const uint8_t *const initiate = static_cast<uint8_t *> (msg_->data ());

    if (size < name_size || memcmp (initiate, "\x08INITIATE", name_size) != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);

    if (size < name_size + crypto_secretbox_MACBYTES
        || size > curve2_max_handshake_command_size)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_INITIATE);

    std::vector<uint8_t, secure_allocator_t<uint8_t> > metadata (size);
    if (curve2_box_open (&metadata[0], initiate + name_size, size - name_size,
                         "CurveZMQINITIATE", get_precom_buffer ())
        != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);

    //  The client has now proven that it owns its permanent key

    rc = parse_metadata (&metadata[0],
                         size - name_size - crypto_secretbox_MACBYTES);
    if (rc != 0) {
        const bool malformed = errno != EINVAL;
        fail (ZMQ_PROTOCOL_ERROR_ZMTP_INVALID_METADATA);
        if (malformed)
            return -1;

        //  The metadata is well-formed, but we do not accept it
        _error_reason = "Invalid metadata";
        state = sending_error;
        return 0;
    }

    return authenticate ();
}

int zmq::curve2_server_t::authenticate ()
{
    if (zap_required () || !options.zap_enforce_domain) {
        //  Use ZAP protocol (RFC 27) to authenticate the user.
        const int rc = session->zap_connect ();
        if (rc == 0) {
            //  The credential is empty if the client is anonymous.
            const std::vector<uint8_t> &client_key = _handshake.client_key ();
            const uint8_t *const credential =
              client_key.empty () ? reinterpret_cast<const uint8_t *> ("")
                                  : &client_key[0];
            send_zap_request ("CURVE2", 6, credential, client_key.size ());
            state = waiting_for_zap_reply;

            //  See the comment in curve_server_t::process_initiate
            if (-1 == receive_and_process_zap_reply ())
                return -1;
            return 0;
        }
        if (options.zap_enforce_domain) {
            session->get_socket ()->event_handshake_failed_no_detail (
              session->get_endpoint (), EFAULT);
            return -1;
        }
    }

    //  This supports the Stonehouse pattern (encryption without authentication).
    state = sending_ready;
    return 0;
}

void zmq::curve2_server_t::handle_zap_status_code ()
{
    zap_client_common_handshake_t::handle_zap_status_code ();

    //  An internal error says nothing about the client. Like after a temporary
    //  error, do not send an ERROR command, so that the client can try again.
    if (status_code == "500")
        state = error_sent;
}

void zmq::curve2_server_t::produce_ready (msg_t *msg_)
{
    const size_t name_size = 6;
    const size_t metadata_length = basic_properties_len ();
    std::vector<uint8_t, secure_allocator_t<uint8_t> > metadata (
      metadata_length);
    add_basic_properties (&metadata[0], metadata_length);

    const int rc =
      msg_->init_size (name_size + metadata_length + crypto_secretbox_MACBYTES);
    errno_assert (rc == 0);

    uint8_t *const ready_command = static_cast<uint8_t *> (msg_->data ());
    memcpy (ready_command, "\x05READY", name_size);
    curve2_box (ready_command + name_size, &metadata[0], metadata_length,
                "CurveZMQREADY---", get_precom_buffer ());

    //  READY uses short nonce 1, so the first MESSAGE uses 2.
    get_and_inc_nonce ();
}

void zmq::curve2_server_t::produce_error (msg_t *msg_) const
{
    const size_t name_size = 6;
    const std::string &reason =
      _error_reason.empty () ? status_code : _error_reason;
    zmq_assert (reason.size () <= UCHAR_MAX);

    std::vector<uint8_t> text (1 + reason.size ());
    text[0] = static_cast<uint8_t> (reason.size ());
    memcpy (&text[1], reason.data (), reason.size ());

    const int rc =
      msg_->init_size (name_size + text.size () + crypto_secretbox_MACBYTES);
    errno_assert (rc == 0);

    uint8_t *const error_command = static_cast<uint8_t *> (msg_->data ());
    memcpy (error_command,
            "\x05"
            "ERROR",
            name_size);
    curve2_box (error_command + name_size, &text[0], text.size (),
                "CurveZMQERROR---", get_precom_buffer ());
}

#endif
