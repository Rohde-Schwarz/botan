/*
* TLS 1.3 Stateless HelloRetryRequest Cookie
* (C) 2026 Jack Lloyd
*     2026 René Meusel - Rohde & Schwarz Networks and Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/tls_cookie_13.h>

#include <botan/assert.h>
#include <botan/hash.h>
#include <botan/mac.h>
#include <botan/mem_ops.h>
#include <botan/tls_ciphersuite.h>
#include <botan/tls_exceptn.h>
#include <botan/tls_extensions_13.h>
#include <botan/tls_messages_13.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/concat_util.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/stl_util.h>
#include <botan/internal/tls_handshake_layer_13.h>
#include <botan/internal/tls_transcript_hash_13.h>
#include <utility>

namespace Botan::TLS {

namespace {

/*
* A stateless HelloRetryRequest cookie carries the format version, the
* negotiated ciphersuite and key exchange group, the time it was issued at, a
* tag naming the association it was issued on, the transcript hash of the
* initial ClientHello, and a MAC over all of that, the client's identity and a
* fingerprint of the initial ClientHello's immutable content.
*
* A server can therefore check a cookie echoed in the client's second
* ClientHello without having kept any per-handshake state.
*/
constexpr uint8_t COOKIE_FORMAT_VERSION = 0x01;

constexpr size_t FORMAT_VERSION_BYTES = 1;
constexpr size_t KEY_SHARE_GROUP_BYTES = 2;
constexpr size_t CIPHERSUITE_BYTES = 2;
constexpr size_t TIMESTAMP_BYTES = 8;
constexpr size_t ASSOCIATION_TAG_BYTES = 8;
constexpr size_t CH1_HASH_LENGTH_BYTES = 1;
constexpr size_t MAC_BYTES = 32;  // full HMAC(SHA-256) output

constexpr size_t COOKIE_HEADER_BYTES = FORMAT_VERSION_BYTES + KEY_SHARE_GROUP_BYTES + CIPHERSUITE_BYTES +
                                       TIMESTAMP_BYTES + ASSOCIATION_TAG_BYTES + CH1_HASH_LENGTH_BYTES;
constexpr size_t COOKIE_MIN_BYTES = COOKIE_HEADER_BYTES + MAC_BYTES;  // + at least one CH1 hash byte

using CookieAssociationTag = std::array<uint8_t, ASSOCIATION_TAG_BYTES>;
using CookieMac = std::array<uint8_t, MAC_BYTES>;

constexpr uint64_t cookie_timestamp(std::chrono::system_clock::time_point when) {
   return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(when.time_since_epoch()).count());
}

CookieAssociationTag cookie_association_tag(std::span<const uint8_t> association,
                                            std::span<const uint8_t> cookie_secret) {
   // If there is no association info just use an all-zero tag
   if(association.empty()) {
      return CookieAssociationTag{};
   }

   BOTAN_ARG_CHECK(!cookie_secret.empty(), "TLS 1.3 cookie secret must not be empty");

   auto hmac = MessageAuthenticationCode::create_or_throw("HMAC(SHA-256)");
   hmac->set_key(cookie_secret);

   // The same domain separator and construction is used as for the DTLS 1.2
   // hello cookie's association tag.
   hmac->update("DTLS cookie association");
   hmac->update(association);

   CookieMac mac{};
   hmac->final(mac);
   return typecast_copy<CookieAssociationTag>(std::span{mac}.first<ASSOCIATION_TAG_BYTES>());
}

CookieMac cookie_mac(std::span<const uint8_t> payload,
                     TLS_Flavor flavor,
                     std::string_view client_identity,
                     std::span<const uint8_t> ch1_fingerprint,
                     std::span<const uint8_t> cookie_secret) {
   BOTAN_ARG_CHECK(!cookie_secret.empty(), "TLS 1.3 cookie secret must not be empty");

   // Note: an empty client_identity is allowed for stream TLS. The MAC then
   //       simply does not bind the cookie to any network identity.

   auto hmac = MessageAuthenticationCode::create_or_throw("HMAC(SHA-256)");
   hmac->set_key(cookie_secret);

   hmac->update("TLS 1.3 stateless HRR cookie");
   hmac->update(payload);
   hmac->update(static_cast<uint8_t>(flavor.is_streaming() ? 1 : 0));
   hmac->update_be(static_cast<uint64_t>(client_identity.size()));
   hmac->update(client_identity);
   hmac->update_be(static_cast<uint64_t>(ch1_fingerprint.size()));
   hmac->update(ch1_fingerprint);

   CookieMac mac{};
   hmac->final(mac);
   return mac;
}

}  // namespace

std::vector<uint8_t> Stateless_Hello_Retry_Cookie::create(const Client_Hello_13& ch1,
                                                          uint16_t ciphersuite,
                                                          std::optional<Named_Group> hrr_key_share_group,
                                                          std::span<const uint8_t> ch1_hash,
                                                          std::string_view client_identity,
                                                          std::span<const uint8_t> cookie_secret,
                                                          std::chrono::system_clock::time_point now,
                                                          TLS_Flavor flavor,
                                                          std::span<const uint8_t> association) {
   BOTAN_ARG_CHECK(!cookie_secret.empty(), "TLS 1.3 stateless HRR cookie requires a non-empty cookie secret");
   BOTAN_ARG_CHECK(!ch1_hash.empty(), "TLS 1.3 stateless HRR cookie requires the initial ClientHello's hash");
   BOTAN_ARG_CHECK(ch1_hash.size() <= 0xFF, "Initial ClientHello hash is unexpectedly long");
   BOTAN_ARG_CHECK(!flavor.is_datagram() || !client_identity.empty(),
                   "DTLS cookie calculation requires the peer identity be set");

   const auto cipher = Ciphersuite::by_id(ciphersuite);
   BOTAN_ARG_CHECK(cipher.has_value(), "TLS 1.3 stateless HRR cookie requires a known ciphersuite");

   // The ClientHello fingerprint is taken with the PRF hash of the ciphersuite
   // selected for the HelloRetryRequest.
   auto prf_hash = HashFunction::create(cipher->prf_algo());
   BOTAN_ARG_CHECK(prf_hash != nullptr,
                   "TLS 1.3 stateless HRR cookie requires the ciphersuite's PRF hash to be available");

   auto payload = concat<std::vector<uint8_t>>(store_be(COOKIE_FORMAT_VERSION),
                                               store_be(hrr_key_share_group.value_or(Named_Group::NONE).wire_code()),
                                               store_be(ciphersuite),
                                               store_be(cookie_timestamp(now)),
                                               cookie_association_tag(association, cookie_secret),
                                               store_be(static_cast<uint8_t>(ch1_hash.size())),
                                               ch1_hash);

   const auto mac = cookie_mac(payload,
                               flavor,
                               client_identity,
                               ch1.stateless_cookie_fingerprint(*prf_hash, hrr_key_share_group.has_value()),
                               cookie_secret);
   append(payload, mac);

   return payload;
}

bool Stateless_Hello_Retry_Cookie::verify(const Client_Hello_13& ch2,
                                          std::string_view client_identity,
                                          std::span<const uint8_t> cookie_secret,
                                          std::chrono::system_clock::time_point now,
                                          std::optional<std::chrono::seconds> lifetime,
                                          TLS_Flavor flavor) {
   BOTAN_ARG_CHECK(!lifetime.has_value() || lifetime->count() >= 0, "Cookie verification requires a positive lifetime");

   const auto& extensions = ch2.extensions();
   const auto* cookie_ext = extensions.get<Cookie>();
   if(cookie_ext == nullptr) {
      return false;
   }

   auto cookie = BufferSlicer(cookie_ext->get_cookie());
   if(cookie.remaining() < COOKIE_MIN_BYTES) {
      return false;
   }

   const auto payload = cookie.take(cookie.remaining() - MAC_BYTES);
   const auto mac = cookie.take(cookie.remaining());
   BOTAN_DEBUG_ASSERT(cookie.empty());

   if(payload.size() < COOKIE_HEADER_BYTES) {
      return false;
   }

   auto payload_bs = BufferSlicer(payload);
   const auto format = load_be(payload_bs.take<FORMAT_VERSION_BYTES>());
   const auto key_share_group = load_be(payload_bs.take<KEY_SHARE_GROUP_BYTES>());
   const auto ciphersuite = load_be(payload_bs.take<CIPHERSUITE_BYTES>());
   const auto timestamp = load_be(payload_bs.take<TIMESTAMP_BYTES>());

   if(format != COOKIE_FORMAT_VERSION) {
      return false;
   }

   // The ClientHello fingerprint is taken with the PRF hash of the ciphersuite
   // conveyed in the cookie. Like the key share request, the ciphersuite is
   // not authenticated until the MAC below verifies.
   const auto cipher = Ciphersuite::by_id(ciphersuite);
   if(!cipher.has_value()) {
      return false;
   }

   auto prf_hash = HashFunction::create(cipher->prf_algo());
   if(prf_hash == nullptr) {
      return false;
   }

   const auto expected_mac =
      cookie_mac(payload,
                 flavor,
                 client_identity,
                 ch2.stateless_cookie_fingerprint(*prf_hash, key_share_group != to_underlying(Named_Group::NONE)),
                 cookie_secret);
   if(!CT::is_equal<uint8_t>(expected_mac, mac).as_bool()) {
      return false;
   }

   if(lifetime.has_value()) {
      // We accept cookies even from the future with respect to our clock
      // since the cookie may have been issued by another server with the
      // same cookie secret whose clock is ahead of ours.

      const auto current = cookie_timestamp(now);
      const auto distance = (current >= timestamp) ? (current - timestamp) : (timestamp - current);

      return std::cmp_less_equal(distance, lifetime->count());
   }

   return true;
}

Stateless_Hello_Retry_Cookie Stateless_Hello_Retry_Cookie::parse_and_verify(
   const Client_Hello_13& ch2,
   std::string_view client_identity,
   std::span<const uint8_t> cookie_secret,
   std::chrono::system_clock::time_point now,
   std::optional<std::chrono::seconds> lifetime,
   TLS_Flavor flavor) {
   if(!verify(ch2, client_identity, cookie_secret, now, lifetime, flavor)) {
      throw TLS_Exception(Alert::IllegalParameter, "ClientHello with stateless cookie did not pass basic verification");
   }

   const auto& extensions = ch2.extensions();
   const auto* cookie_ext = extensions.get<Cookie>();
   if(cookie_ext == nullptr) {
      throw TLS_Exception(Alert::IllegalParameter, "ClientHello with stateless cookie missing cookie extension");
   }

   auto out = Stateless_Hello_Retry_Cookie{};
   out.m_flavor = flavor;
   out.m_raw_cookie = cookie_ext->get_cookie();

   auto cookie = BufferSlicer(out.m_raw_cookie);

   if(cookie.remaining() < COOKIE_HEADER_BYTES) {
      throw TLS_Exception(Alert::IllegalParameter, "ClientHello with too short stateless cookie header");
   }

   cookie.skip(FORMAT_VERSION_BYTES);  // already verified
   out.m_key_share_group = [&]() -> std::optional<Named_Group> {
      const auto key_share_group = load_be(cookie.take<KEY_SHARE_GROUP_BYTES>());
      if(key_share_group == to_underlying(Named_Group::NONE)) {
         return std::nullopt;
      } else {
         return Named_Group(key_share_group);
      }
   }();
   out.m_ciphersuite = load_be(cookie.take<CIPHERSUITE_BYTES>());
   cookie.skip(TIMESTAMP_BYTES);  // already verified
   cookie.copy_into(out.m_association_tag);
   const auto ch1_hash_length = static_cast<size_t>(cookie.take_byte());

   // The stored transcript hash of the initial ClientHello must fit the PRF
   // hash of the ciphersuite negotiated in the original handshake.
   const auto cipher = Ciphersuite::by_id(out.m_ciphersuite);
   if(!cipher.has_value()) {
      throw TLS_Exception(Alert::IllegalParameter, "ClientHello with stateless cookie has unknown ciphersuite");
   }

   const auto prf_hash = HashFunction::create_or_throw(cipher->prf_algo());
   if(prf_hash->output_length() != ch1_hash_length || ch1_hash_length + MAC_BYTES != cookie.remaining()) {
      throw TLS_Exception(
         Alert::IllegalParameter,
         "ClientHello with stateless cookie has initial ClientHello hash length not matching negotiated ciphersuite");
   }

   out.m_ch1_hash = cookie.copy_as_vector(ch1_hash_length);
   cookie.skip(MAC_BYTES);  // already verified
   BOTAN_DEBUG_ASSERT(cookie.empty());

   return out;
}

bool Stateless_Hello_Retry_Cookie::matches_association(std::span<const uint8_t> association,
                                                       std::span<const uint8_t> secret) const {
   // Else the tag asked for would be the one of a cookie naming no association
   BOTAN_ARG_CHECK(!association.empty(), "TLS 1.3 cookie association must be identified");

   return CT::is_equal<uint8_t>(m_association_tag, cookie_association_tag(association, secret)).as_bool();
}

}  // namespace Botan::TLS
