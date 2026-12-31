/* SPDX-License-Identifier: MPL-2.0 */

#ifndef __ZMQ_CURVE2_CLIENT_HPP_INCLUDED__
#define __ZMQ_CURVE2_CLIENT_HPP_INCLUDED__

#include "curve2_tools.hpp"

#ifdef ZMQ_HAVE_CURVE2

#include "curve_mechanism_base.hpp"
#include "options.hpp"

namespace zmq
{
class msg_t;
class session_base_t;

class curve2_client_t ZMQ_FINAL : public curve_mechanism_base_t
{
  public:
    curve2_client_t (session_base_t *session_,
                     const options_t &options_,
                     const uint8_t (&prologue_)[curve2_prologue_size]);
    ~curve2_client_t () ZMQ_FINAL;

    // mechanism implementation
    int next_handshake_command (msg_t *msg_) ZMQ_FINAL;
    int process_handshake_command (msg_t *msg_) ZMQ_FINAL;
    int encode (msg_t *msg_) ZMQ_FINAL;
    int decode (msg_t *msg_) ZMQ_FINAL;
    status_t status () const ZMQ_FINAL;

  private:
    enum state_t
    {
        send_hello,
        expect_welcome,
        send_initiate,
        expect_ready,
        error_received,
        connected
    };

    //  Current FSM state
    state_t _state;

    curve2_client_handshake_t _handshake;

    curve2_message_sequence_t _received;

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
