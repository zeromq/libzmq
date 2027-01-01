/* SPDX-License-Identifier: MPL-2.0 */

#ifndef __ZMQ_CRYPT_CLIENT_HPP_INCLUDED__
#define __ZMQ_CRYPT_CLIENT_HPP_INCLUDED__

#include "crypt_tools.hpp"

#ifdef ZMQ_HAVE_CRYPT

#include "mechanism_base.hpp"
#include "options.hpp"

#include <vector>

namespace zmq
{
class msg_t;
class session_base_t;

class crypt_client_t ZMQ_FINAL : public mechanism_base_t
{
  public:
    crypt_client_t (session_base_t *session_,
                    const options_t &options_,
                    const uint8_t (&prologue_)[crypt_prologue_size]);

    // mechanism implementation
    int next_handshake_command (msg_t *msg_) ZMQ_FINAL;
    int process_handshake_command (msg_t *msg_) ZMQ_FINAL;
    int encode (msg_t *msg_) ZMQ_FINAL;
    int decode (msg_t *msg_) ZMQ_FINAL;
    status_t status () const ZMQ_FINAL;

  private:
    enum state_t
    {
        send_offer,
        expect_select,
        send_hello,
        expect_welcome,
        send_initiate,
        expect_ready,
        error_received,
        connected
    };

    //  Current FSM state
    state_t _state;

    //  Negotiation. We keep the OFFER command until we have received SELECT.
    uint8_t _prologue[crypt_prologue_size];
    std::vector<uint8_t> _offer;
    uint8_t _hash[crypt_hash_size];

    crypt_client_handshake_t _handshake;
    crypt_session_t _session;

    void produce_offer (msg_t *msg_);
    int process_select (const uint8_t *msg_data_, size_t msg_size_);
    int produce_hello (msg_t *msg_);
    int process_welcome (const uint8_t *msg_data_, size_t msg_size_);
    void produce_initiate (msg_t *msg_);
    int process_ready (const uint8_t *msg_data_, size_t msg_size_);
    int process_error (const uint8_t *msg_data_, size_t msg_size_);

    //  Emits a handshake failed event, sets errno to EPROTO and returns -1.
    int fail (int event_code_);
};
}

#endif

#endif
