/* SPDX-License-Identifier: MPL-2.0 */

#ifndef __ZMQ_CURVE2_SERVER_HPP_INCLUDED__
#define __ZMQ_CURVE2_SERVER_HPP_INCLUDED__

#include "curve2_tools.hpp"

#ifdef ZMQ_HAVE_CURVE2

#include "curve_mechanism_base.hpp"
#include "options.hpp"
#include "zap_client.hpp"

#include <string>

namespace zmq
{
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4250)
#endif
class curve2_server_t ZMQ_FINAL : public zap_client_common_handshake_t,
                                  public curve_mechanism_base_t
{
  public:
    curve2_server_t (session_base_t *session_,
                     const std::string &peer_address_,
                     const options_t &options_,
                     const uint8_t (&prologue_)[curve2_prologue_size]);
    ~curve2_server_t ();

    // mechanism implementation
    int next_handshake_command (msg_t *msg_);
    int process_handshake_command (msg_t *msg_);
    int encode (msg_t *msg_);
    int decode (msg_t *msg_);
    int zap_msg_available ();

  private:
    curve2_server_handshake_t _handshake;

    curve2_message_sequence_t _received;

    //  Reason to send in the ERROR command, if this is not a ZAP status code
    std::string _error_reason;

    int process_hello (msg_t *msg_);
    void produce_welcome (msg_t *msg_) const;
    int process_initiate (msg_t *msg_);
    void produce_ready (msg_t *msg_);
    void produce_error (msg_t *msg_) const;

    int authenticate ();
    void handle_zap_status_code ();

    //  Emits a handshake failed event, sets errno to EPROTO and returns -1.
    int fail (int event_code_);
};
#ifdef _MSC_VER
#pragma warning(pop)
#endif
}

#endif

#endif
