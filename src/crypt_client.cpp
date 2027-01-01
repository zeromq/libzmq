/* SPDX-License-Identifier: MPL-2.0 */

#include "precompiled.hpp"
#include "macros.hpp"

#include "crypt_client.hpp"

#ifdef ZMQ_HAVE_CRYPT

#include "err.hpp"
#include "msg.hpp"
#include "session_base.hpp"
#include "secure_allocator.hpp"

#include <vector>

zmq::crypt_client_t::crypt_client_t (
  session_base_t *session_,
  const options_t &options_,
  const uint8_t (&prologue_)[crypt_prologue_size]) :
    mechanism_base_t (session_, options_),
    _state (send_offer),
    _handshake (
      &options_.crypt_server_key[0],
      options_.crypt_secret_key_set ? &options_.crypt_own_public_key[0] : NULL,
      options_.crypt_secret_key_set ? options_.crypt_secret_key : NULL)
{
    memcpy (_prologue, prologue_, sizeof _prologue);
    memset (_hash, 0, sizeof _hash);
}

int zmq::crypt_client_t::fail (int event_code_)
{
    session->get_socket ()->event_handshake_failed_protocol (
      session->get_endpoint (), event_code_);
    errno = EPROTO;
    return -1;
}

int zmq::crypt_client_t::next_handshake_command (msg_t *msg_)
{
    int rc = 0;

    switch (_state) {
        case send_offer:
            produce_offer (msg_);
            _state = expect_select;
            break;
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

int zmq::crypt_client_t::process_handshake_command (msg_t *msg_)
{
    const uint8_t *const msg_data = static_cast<uint8_t *> (msg_->data ());
    const size_t msg_size = msg_->size ();

    int rc = 0;
    if (_state == expect_select
        && crypt_is_command (msg_data, msg_size, "SELECT"))
        rc = process_select (msg_data, msg_size);
    else if (_state == expect_welcome
             && crypt_is_command (msg_data, msg_size, "WELCOME"))
        rc = process_welcome (msg_data, msg_size);
    else if (_state == expect_ready
             && crypt_is_command (msg_data, msg_size, "READY"))
        rc = process_ready (msg_data, msg_size);
    else if (_state == expect_ready
             && crypt_is_command (msg_data, msg_size, "ERROR"))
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

int zmq::crypt_client_t::encode (msg_t *msg_)
{
    zmq_assert (_state == connected);
    _session.encode (msg_);
    return 0;
}

int zmq::crypt_client_t::decode (msg_t *msg_)
{
    zmq_assert (_state == connected);
    int error_event_code;
    if (_session.decode (msg_, &error_event_code) != 0)
        return fail (error_event_code);
    return 0;
}

zmq::mechanism_t::status_t zmq::crypt_client_t::status () const
{
    if (_state == connected)
        return mechanism_t::ready;
    if (_state == error_received)
        return mechanism_t::error;

    return mechanism_t::handshaking;
}

void zmq::crypt_client_t::produce_offer (msg_t *msg_)
{
    _offer = crypt_make_offer ();
    const int rc = msg_->init_size (_offer.size ());
    errno_assert (rc == 0);
    memcpy (msg_->data (), &_offer[0], _offer.size ());
}

int zmq::crypt_client_t::process_select (const uint8_t *msg_data_,
                                         size_t msg_size_)
{
    switch (crypt_check_select (msg_data_, msg_size_)) {
        case crypt_negotiation_malformed:
            return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_UNSPECIFIED);
        case crypt_negotiation_no_suite:
            return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MECHANISM_MISMATCH);
        case crypt_negotiation_ok:
            break;
    }
    crypt_transcript_hash (_hash, _prologue, sizeof _prologue, &_offer[0],
                           _offer.size (), msg_data_, msg_size_);
    _state = send_hello;
    return 0;
}

int zmq::crypt_client_t::produce_hello (msg_t *msg_)
{
    int rc = msg_->init_size (_handshake.hello_size ());
    errno_assert (rc == 0);

    //  This cannot fail since the server key was validated by the socket.
    rc =
      _handshake.produce_hello (_hash, static_cast<uint8_t *> (msg_->data ()));
    zmq_assert (rc == 0);
    return 0;
}

int zmq::crypt_client_t::process_welcome (const uint8_t *msg_data_,
                                          size_t msg_size_)
{
    if (msg_size_ != _handshake.welcome_size ())
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_WELCOME);

    crypt_session_keys_t keys;
    if (_handshake.process_welcome (msg_data_, msg_size_, &keys) != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);
    _session.set_keys (keys.client, keys.server);

    _state = send_initiate;
    return 0;
}

void zmq::crypt_client_t::produce_initiate (msg_t *msg_)
{
    const size_t metadata_length = basic_properties_len ();
    std::vector<uint8_t, secure_allocator_t<uint8_t> > metadata (
      metadata_length);
    add_basic_properties (&metadata[0], metadata_length);

    _session.produce (msg_, "INITIATE", &metadata[0], metadata_length);
}

int zmq::crypt_client_t::process_ready (const uint8_t *msg_data_,
                                        size_t msg_size_)
{
    const size_t name_size = 6;
    if (msg_size_ < name_size + crypto_secretbox_MACBYTES
        || msg_size_ > crypt_max_handshake_command_size)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_READY);

    std::vector<uint8_t, secure_allocator_t<uint8_t> > metadata (msg_size_);
    if (_session.open (&metadata[0], msg_data_, msg_size_, "READY") != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_CRYPTOGRAPHIC);

    const size_t metadata_size =
      msg_size_ - name_size - crypto_secretbox_MACBYTES;
    if (!crypt_metadata_t ().parse (&metadata[0], metadata_size)
        || parse_metadata (&metadata[0], metadata_size) != 0)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_INVALID_METADATA);

    _state = connected;
    return 0;
}

int zmq::crypt_client_t::process_error (const uint8_t *msg_data_,
                                        size_t msg_size_)
{
    //  The error reason is an octet for its size, and up to 255 characters
    const size_t name_size = 6;
    const size_t max_reason_size = 1 + 255;
    if (msg_size_ < name_size + crypto_secretbox_MACBYTES + 1
        || msg_size_ > name_size + crypto_secretbox_MACBYTES + max_reason_size)
        return fail (ZMQ_PROTOCOL_ERROR_ZMTP_MALFORMED_COMMAND_ERROR);

    uint8_t reason[max_reason_size];
    if (_session.open (reason, msg_data_, msg_size_, "ERROR") != 0)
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
