/* SPDX-License-Identifier: MPL-2.0 */

#ifndef __ZMQ_CRYPT_SERVER_HPP_INCLUDED__
#define __ZMQ_CRYPT_SERVER_HPP_INCLUDED__

#include "crypt_tools.hpp"

#ifdef ZMQ_HAVE_CRYPT

#include "options.hpp"
#include "zap_client.hpp"

#include <string>
#include <vector>

namespace zmq
{
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4250)
#endif
class crypt_server_t ZMQ_FINAL : public zap_client_common_handshake_t
{
  public:
    crypt_server_t (session_base_t *session_,
                    const std::string &peer_address_,
                    const options_t &options_,
                    const uint8_t (&prologue_)[crypt_prologue_size]);

    // mechanism implementation
    int next_handshake_command (msg_t *msg_);
    int process_handshake_command (msg_t *msg_);
    int encode (msg_t *msg_);
    int decode (msg_t *msg_);
    int zap_msg_available ();

  private:
    //  The negotiation takes place while we wait for the HELLO command, the base
    //  class has no states for it.
    enum negotiation_state_t
    {
        expect_offer,
        send_select,
        negotiated
    };
    negotiation_state_t _negotiation_state;

    uint8_t _prologue[crypt_prologue_size];
    std::vector<uint8_t> _select;
    uint8_t _hash[crypt_hash_size];

    crypt_server_handshake_t _handshake;
    crypt_session_t _session;

    //  Reason to send in the ERROR command, if this is not a ZAP status code
    std::string _error_reason;

    int process_offer (msg_t *msg_);
    void produce_select (msg_t *msg_);
    int process_hello (msg_t *msg_);
    void produce_welcome (msg_t *msg_) const;
    int process_initiate (msg_t *msg_);
    void produce_ready (msg_t *msg_);
    void produce_error (msg_t *msg_);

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
