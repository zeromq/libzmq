/* SPDX-License-Identifier: MPL-2.0 */

#include "precompiled.hpp"
#include "macros.hpp"

#include "crypt_server.hpp"

#ifdef ZMQ_HAVE_CRYPT

#include "err.hpp"
#include "msg.hpp"
#include "session_base.hpp"
#include "secure_allocator.hpp"

#include <vector>

zmq::crypt_server_t::crypt_server_t (
  session_base_t *session_,
  const std::string &peer_address_,
  const options_t &options_,
  const uint8_t (&prologue_)[crypt_prologue_size]) :
    mechanism_base_t (session_, options_),
    zap_client_common_handshake_t (
      session_, peer_address_, options_, sending_ready),
    _negotiation_state (expect_offer),
    _handshake (&options_.crypt_own_public_key[0], options_.crypt_secret_key)
{
    memcpy (_prologue, prologue_, sizeof _prologue);
    memset (_hash, 0, sizeof _hash);
}

int zmq::crypt_server_t::fail (int event_code_)
{
    session->get_socket ()->event_handshake_failed_protocol (
      session->get_endpoint (), event_code_);
    errno = EPROTO;
    return -1;
}

int zmq::crypt_server_t::next_handshake_command (msg_t *msg_)
{
    if (_negotiation_state == send_select) {
        produce_select (msg_);
        _negotiation_state = negotiated;
        return 0;
    }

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

int zmq::crypt_server_t::process_handshake_command (msg_t *msg_)
{
    int rc = 0;

    switch (state) {
        case waiting_for_hello:
            if (_negotiation_state == expect_offer)
                rc = process_offer (msg_);
            else if (_negotiation_state == negotiated)
                rc = process_hello (msg_);
            else
                rc = fail (ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);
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

int zmq::crypt_server_t::encode (msg_t *msg_)
{
    zmq_assert (state == ready);
    _session.encode (msg_);
    return 0;
}

int zmq::crypt_server_t::decode (msg_t *msg_)
{
    zmq_assert (state == ready);
    int error_event_code;
    if (_session.decode (msg_, &error_event_code) != 0)
        return fail (error_event_code);
    return 0;
}

int zmq::crypt_server_t::zap_msg_available ()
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

int zmq::crypt_server_t::process_offer (msg_t *msg_)
{
    const int rc = check_basic_command_structure (msg_);
    if (rc == -1)
        return -1;

    const size_t size = msg_->size ();
    const uint8_t *const offer = static_cast<uint8_t *> (msg_->data ());

    if (!crypt_is_command (offer, size, "OFFER"))
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);

    switch (crypt_check_offer (offer, size)) {
        case crypt_negotiation_malformed:
            return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_UNSPECIFIED);
        case crypt_negotiation_no_suite:
            //  We must not send an ERROR command here, since nothing protects it
            return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MECHANISM_MISMATCH);
        case crypt_negotiation_ok:
            break;
    }

    _select = crypt_make_select ();
    crypt_transcript_hash (_hash, _prologue, sizeof _prologue, offer, size,
                           &_select[0], _select.size ());
    _negotiation_state = send_select;
    return 0;
}

void zmq::crypt_server_t::produce_select (msg_t *msg_)
{
    const int rc = msg_->init_size (_select.size ());
    errno_assert (rc == 0);
    memcpy (msg_->data (), &_select[0], _select.size ());
}

int zmq::crypt_server_t::process_hello (msg_t *msg_)
{
    int rc = check_basic_command_structure (msg_);
    if (rc == -1)
        return -1;

    const size_t size = msg_->size ();
    const uint8_t *const hello = static_cast<uint8_t *> (msg_->data ());

    if (!crypt_is_command (hello, size, "HELLO"))
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);

    if (!crypt_server_handshake_t::is_valid_hello_size (size))
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_HELLO);

    crypt_session_keys_t keys;
    if (_handshake.process_hello (_hash, hello, size, &keys) != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);
    _session.set_keys (keys.server, keys.client);

    state = sending_welcome;
    return 0;
}

void zmq::crypt_server_t::produce_welcome (msg_t *msg_) const
{
    const std::vector<uint8_t> &welcome = _handshake.welcome ();
    const int rc = msg_->init_size (welcome.size ());
    errno_assert (rc == 0);
    memcpy (msg_->data (), &welcome[0], welcome.size ());
}

int zmq::crypt_server_t::process_initiate (msg_t *msg_)
{
    int rc = check_basic_command_structure (msg_);
    if (rc == -1)
        return -1;

    const size_t name_size = 9;
    const size_t size = msg_->size ();
    const uint8_t *const initiate = static_cast<uint8_t *> (msg_->data ());

    if (!crypt_is_command (initiate, size, "INITIATE"))
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_UNEXPECTED_COMMAND);

    if (size < name_size + crypto_secretbox_MACBYTES
        || size > crypt_max_handshake_command_size)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_INITIATE);

    std::vector<uint8_t, secure_allocator_t<uint8_t> > metadata (size);
    if (_session.open (&metadata[0], initiate, size, "INITIATE") != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);

    //  The client has now proven that it owns its permanent key

    const size_t metadata_size = size - name_size - crypto_secretbox_MACBYTES;
    if (!crypt_metadata_t ().parse (&metadata[0], metadata_size))
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_INVALID_METADATA);

    if (parse_metadata (&metadata[0], metadata_size) != 0) {
        //  The metadata is well-formed, but we do not accept it
        fail (ZMQ_PROTOCOL_ERROR_ZMTP_INVALID_METADATA);
        _error_reason = "Invalid metadata";
        state = sending_error;
        return 0;
    }

    return authenticate ();
}

int zmq::crypt_server_t::authenticate ()
{
    if (zap_required () || !options.zap_enforce_domain) {
        //  Use ZAP protocol (RFC 27) to authenticate the user.
        const int rc = session->zap_connect ();
        if (rc == 0) {
            //  The name of the suite, and the key of the client, which is
            //  empty if the client is anonymous.
            const std::vector<uint8_t> &client_key = _handshake.client_key ();
            const uint8_t *credentials[] = {
              reinterpret_cast<const uint8_t *> (crypt_suite_name),
              client_key.empty () ? reinterpret_cast<const uint8_t *> ("")
                                  : &client_key[0]};
            size_t credentials_sizes[] = {strlen (crypt_suite_name),
                                          client_key.size ()};
            send_zap_request ("CRYPT", 5, credentials, credentials_sizes, 2);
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

void zmq::crypt_server_t::handle_zap_status_code ()
{
    zap_client_common_handshake_t::handle_zap_status_code ();

    //  An internal error says nothing about the client. Like after a temporary
    //  error, do not send an ERROR command, so that the client can try again.
    if (status_code == "500")
        state = error_sent;
}

void zmq::crypt_server_t::produce_ready (msg_t *msg_)
{
    const size_t metadata_length = basic_properties_len ();
    std::vector<uint8_t, secure_allocator_t<uint8_t> > metadata (
      metadata_length);
    add_basic_properties (&metadata[0], metadata_length);

    _session.produce (msg_, "READY", &metadata[0], metadata_length);
}

void zmq::crypt_server_t::produce_error (msg_t *msg_)
{
    const std::string &reason =
      _error_reason.empty () ? status_code : _error_reason;
    zmq_assert (reason.size () <= UCHAR_MAX);

    std::vector<uint8_t> text (1 + reason.size ());
    text[0] = static_cast<uint8_t> (reason.size ());
    memcpy (&text[1], reason.data (), reason.size ());

    _session.produce (msg_, "ERROR", &text[0], text.size ());
}

#endif
