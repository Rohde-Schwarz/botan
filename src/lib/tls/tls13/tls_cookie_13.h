/*
* TLS 1.3 Stateless HelloRetryRequest Cookie
* (C) 2026 Jack Lloyd
*     2026 René Meusel - Rohde & Schwarz Networks and Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TLS_COOKIE_13_H_
#define BOTAN_TLS_COOKIE_13_H_

#include <botan/tls_extensions.h>
#include <botan/tls_session_id.h>
#include <botan/tls_version.h>
#include <botan/internal/tls_types_13.h>
#include <array>
#include <chrono>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace Botan::TLS {

class Client_Hello_13;
class Hello_Retry_Request;
class Transcript_Hash_State;

/**
 * Stateless cookie conveyed in the "cookie" extension of a TLS 1.3
 * HelloRetryRequest message. It allows a server to verify a client's second
 * ClientHello without keeping any per-handshake state.
 *
 * The cookie binds the initial ClientHello's immutable content (a fingerprint
 * taken with the PRF hash of the selected ciphersuite, see
 * `Client_Hello_13::stateless_cookie_fingerprint()`), the negotiated
 * parameters of the HelloRetryRequest, the issuing time and optionally the
 * peer's network identity together with an HMAC under an application-provided
 * secret.
 */
class BOTAN_TEST_API Stateless_Hello_Retry_Cookie {
   private:
      Stateless_Hello_Retry_Cookie() = default;

   public:
      /**
       * Create a stateless cookie for a HelloRetryRequest answering @p ch1.
       *
       * @param ch1 the initial ClientHello received from the peer
       * @param ciphersuite the ciphersuite selected for the HelloRetryRequest
       * @param hrr_key_share_group the key exchange group requested via the
       *                            HelloRetryRequest's "key_share" extension,
       *                            or std::nullopt if it did not request a new
       *                            key share
       * @param ch1_hash the transcript hash over the initial ClientHello, as
       *                 conveyed in the HelloRetryRequest (see
       *                 `Transcript_Hash_State::respawn_after_hello_retry_request()`)
       * @param client_identity the peer's network identity (may be empty for
       *                        TLS, must not be empty for DTLS)
       * @param cookie_secret the application-provided secret to MAC the cookie
       * @param now the current time (from `Callbacks::tls_current_timestamp`)
       * @param flavor whether the cookie is issued in TLS or DTLS
       * @param association optional association tag input (future-proofing for
       *                    DTLS 1.3 connection restarts)
       *
       * @return the serialized cookie as carried in the "cookie" extension
       */
      static std::vector<uint8_t> create(const Client_Hello_13& ch1,
                                         uint16_t ciphersuite,
                                         std::optional<Named_Group> hrr_key_share_group,
                                         std::span<const uint8_t> ch1_hash,
                                         std::string_view client_identity,
                                         std::span<const uint8_t> cookie_secret,
                                         std::chrono::system_clock::time_point now,
                                         TLS_Flavor flavor,
                                         std::span<const uint8_t> association = {});

      /**
       * Verifies the MAC and lifetime validity of a stateless cookie received
       * in the "cookie" extension of a client's second ClientHello.
       *
       * Note that the MAC covers a fingerprint of the immutable parts of the
       * initial ClientHello. Since the second ClientHello must not change
       * those parts (RFC 9846 4.2.2), verifying the cookie against @p ch2
       * implicitly verifies that the client did not tamper with them.
       *
       * @param ch2 the second ClientHello received from the peer
       * @param client_identity the peer's network identity (may be empty for
       *                        TLS, must not be empty for DTLS)
       * @param cookie_secret the application-provided secret to verify the
       *                      cookie's MAC
       * @param now the current time (from `Callbacks::tls_current_timestamp`)
       * @param lifetime how long a cookie remains acceptable, or std::nullopt
       *                 to disable expiry
       * @param flavor whether the cookie is verified in TLS or DTLS
       *
       * @return true if the cookie is valid, false if it is malformed
       */
      static bool verify(const Client_Hello_13& ch2,
                         std::string_view client_identity,
                         std::span<const uint8_t> cookie_secret,
                         std::chrono::system_clock::time_point now,
                         std::optional<std::chrono::seconds> lifetime,
                         TLS_Flavor flavor);

      /**
       * Parse and verify a stateless cookie received in the "cookie" extension
       * of a client's second ClientHello.
       *
       * Note that the MAC covers a fingerprint of the immutable parts of the
       * initial ClientHello. Since the second ClientHello must not change
       * those parts (RFC 9846 4.2.2), verifying the cookie against @p ch2
       * implicitly verifies that the client did not tamper with them.
       *
       * @param ch2 the second ClientHello received from the peer
       * @param client_identity the peer's network identity (may be empty for
       *                        TLS, must not be empty for DTLS)
       * @param cookie_secret the application-provided secret to verify the
       *                      cookie's MAC
       * @param now the current time (from `Callbacks::tls_current_timestamp`)
       * @param lifetime how long a cookie remains acceptable, or std::nullopt
       *                 to disable expiry
       * @param flavor whether the cookie is verified in TLS or DTLS
       *
       * @return the parsed and verified cookie
       *
       * @throws TLS_Exception if the cookie is malformed, was tampered with,
       *         or has expired
       */
      static Stateless_Hello_Retry_Cookie parse_and_verify(const Client_Hello_13& ch2,
                                                           std::string_view client_identity,
                                                           std::span<const uint8_t> cookie_secret,
                                                           std::chrono::system_clock::time_point now,
                                                           std::optional<std::chrono::seconds> lifetime,
                                                           TLS_Flavor flavor);

      TLS_Flavor flavor() const { return m_flavor; }

      uint16_t ciphersuite() const { return m_ciphersuite; }

      std::optional<Named_Group> key_share_group() const { return m_key_share_group; }

      const std::vector<uint8_t>& initial_client_hello_hash() const { return m_ch1_hash; }

      const std::vector<uint8_t>& raw_cookie() const { return m_raw_cookie; }

      /**
       * Check whether this cookie was issued on the given @p association.
       * Meaningful only for datagram flavors where an application tracks
       * associations (future-proofing for DTLS 1.3 connection restarts).
       *
       * @param association the association identifier (must not be empty)
       * @param secret the cookie secret the association tag is derived with
       */
      bool matches_association(std::span<const uint8_t> association, std::span<const uint8_t> secret) const;

   private:
      TLS_Flavor m_flavor = TLS_Flavor::TLS;
      std::array<uint8_t, 8> m_association_tag = {};
      uint16_t m_ciphersuite = 0;
      std::optional<Named_Group> m_key_share_group;
      std::vector<uint8_t> m_ch1_hash;
      std::vector<uint8_t> m_raw_cookie;
};

}  // namespace Botan::TLS

#endif  // BOTAN_TLS_COOKIE_13_H_
