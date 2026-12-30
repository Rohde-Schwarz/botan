/*
* (C) 2022 Jack Lloyd
* (C) 2022 Hannes Rantzsch, René Meusel - neXenio
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_TLS_13)

   #include <botan/exceptn.h>
   #include <botan/hash.h>
   #include <botan/hex.h>
   #include <botan/tls_messages_13.h>
   #include <botan/internal/concat_util.h>
   #include <botan/internal/loadstor.h>
   #include <botan/internal/stl_util.h>
   #include <botan/internal/tls_cookie_13.h>
   #include <botan/internal/tls_transcript_hash_13.h>
   #include <botan/internal/tls_types_13.h>
   #include <chrono>

using namespace Botan::TLS;

namespace Botan_Tests {

namespace {

auto make_header(Handshake_Type type, size_t length) {
   const auto len = Botan::store_be(length);
   return HandshakeProtocolHeader(Botan::concat(Botan::store_be(type), std::span{len}.last<3>()));
}

auto make_header_and_msg(Handshake_Type type, std::span<const uint8_t> data) {
   return std::make_pair(make_header(type, data.size()), SerializedHandshakeMessage(data));
}

auto make_header_and_msg(Handshake_Type type, std::string_view hex_data) {
   auto msg = SerializedHandshakeMessage(Botan::hex_decode(hex_data));
   return std::make_pair(make_header(type, msg.size()), std::move(msg));
}

auto reference_hash(const std::vector<std::pair<Handshake_Type, std::string_view>>& msgs) {
   auto hash = Botan::HashFunction::create_or_throw("SHA-256");
   for(const auto& [type, hex_data] : msgs) {
      const auto [hdr, msg] = make_header_and_msg(type, hex_data);
      hash->update(hdr);
      hash->update(msg);
   }
   return hash->final_stdvec();
}

/*
 * A minimal HelloRetryRequest (without its handshake message header) selecting
 * TLS_AES_128_GCM_SHA256 (PRF: SHA-256) and requesting an x25519 key share.
 * Note that a HelloRetryRequest parsed off the wire does not carry the hash of
 * the initial ClientHello.
 */
auto wire_hello_retry_request() {
   const auto msg = Botan::hex_decode(
      "03 03"                                                              // legacy version
      "CF 21 AD 74 E5 9A 61 11 BE 1D 8C 02 1E 65 B8 91 C2 A2 11 16 7A BB"  // HelloRetryRequest
      "8C 5E 07 9E 09 E2 C8 A8 33 9C"                                      //   ... random marker
      "00"                                                                 // empty session ID
      "13 01"                                                              // TLS_AES_128_GCM_SHA256
      "00"                                                                 // compression
      "00 0c"                                                              // extensions block
      "00 2b 00 02 03 04"                                                  // supported_versions: TLS 1.3
      "00 33 00 02 00 1d");                                                // key_share: x25519
   return std::get<Hello_Retry_Request>(Server_Hello_13::parse(msg, TLS_Flavor::TLS));
}

std::vector<Test::Result> transcript_hash() {
   // Client Hello taken from RFC 8448 0-RTT
   const auto psk_client_hello = Botan::hex_decode(
      /* 01 00 01 fc - handshake message header */
      "03 03 1b c3 ce b6 bb e3 9c ff"
      "93 83 55 b5 a5 0a db 6d b2 1b 7a 6a f6 49 d7 b4 bc 41 9d 78 76"
      "48 7d 95 00 00 06 13 01 13 03 13 02 01 00 01 cd 00 00 00 0b 00"
      "09 00 00 06 73 65 72 76 65 72 ff 01 00 01 00 00 0a 00 14 00 12"
      "00 1d 00 17 00 18 00 19 01 00 01 01 01 02 01 03 01 04 00 33 00"
      "26 00 24 00 1d 00 20 e4 ff b6 8a c0 5f 8d 96 c9 9d a2 66 98 34"
      "6c 6b e1 64 82 ba dd da fe 05 1a 66 b4 f1 8d 66 8f 0b 00 2a 00"
      "00 00 2b 00 03 02 03 04 00 0d 00 20 00 1e 04 03 05 03 06 03 02"
      "03 08 04 08 05 08 06 04 01 05 01 06 01 02 01 04 02 05 02 06 02"
      "02 02 00 2d 00 02 01 01 00 1c 00 02 40 01 00 15 00 57 00 00 00"
      "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
      "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
      "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
      "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
      "00 29 00 dd 00 b8 00 b2 2c 03 5d 82 93 59 ee 5f f7 af 4e c9 00"
      "00 00 00 26 2a 64 94 dc 48 6d 2c 8a 34 cb 33 fa 90 bf 1b 00 70"
      "ad 3c 49 88 83 c9 36 7c 09 a2 be 78 5a bc 55 cd 22 60 97 a3 a9"
      "82 11 72 83 f8 2a 03 a1 43 ef d3 ff 5d d3 6d 64 e8 61 be 7f d6"
      "1d 28 27 db 27 9c ce 14 50 77 d4 54 a3 66 4d 4e 6d a4 d2 9e e0"
      "37 25 a6 a4 da fc d0 fc 67 d2 ae a7 05 29 51 3e 3d a2 67 7f a5"
      "90 6c 5b 3f 7d 8f 92 f2 28 bd a4 0d da 72 14 70 f9 fb f2 97 b5"
      "ae a6 17 64 6f ac 5c 03 27 2e 97 07 27 c6 21 a7 91 41 ef 5f 7d"
      "e6 50 5e 5b fb c3 88 e9 33 43 69 40 93 93 4a e4 d3 57 fa d6 aa"
      "cb 00 21 20 3a dd 4f b2 d8 fd f8 22 a0 ca 3c f7 67 8e f5 e8 8d"
      "ae 99 01 41 c5 92 4d 57 bb 6f a3 1b 9e 5f 9d");

   const auto sha256_truncated_ch =
      Botan::hex_decode("63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14");
   const auto sha256_full_ch = Botan::hex_decode("08ad0fa05d7c7233b1775ba2ff9f4c5b8b59276b7f227f13a976245f5d960913");

   const auto client_hello_no_psk = Botan::hex_decode(
      /* 01 00 00 c0 - handshake message header */
      "03 03 cb 34 ec b1 e7 81 63 ba 1c 38 c6 da cb 19 6a 6d ff a2 1a"
      "8d 99 12 ec 18 a2 ef 62 83 02 4d ec e7 00 00 06 13 01 13 03 13"
      "02 01 00 00 91 00 00 00 0b 00 09 00 00 06 73 65 72 76 65 72 ff"
      "01 00 01 00 00 0a 00 14 00 12 00 1d 00 17 00 18 00 19 01 00 01"
      "01 01 02 01 03 01 04 00 23 00 00 00 33 00 26 00 24 00 1d 00 20"
      "99 38 1d e5 60 e4 bd 43 d2 3d 8e 43 5a 7d ba fe b3 c0 6e 51 c1"
      "3c ae 4d 54 13 69 1e 52 9a af 2c 00 2b 00 03 02 03 04 00 0d 00"
      "20 00 1e 04 03 05 03 06 03 02 03 08 04 08 05 08 06 04 01 05 01"
      "06 01 02 01 04 02 05 02 06 02 02 02 00 2d 00 02 01 01 00 1c 00"
      "02 40 01");

   const auto sha256_full_ch_no_psk =
      Botan::hex_decode("4db255f30da09a407c841720be831a06a5aa9b3662a5f44267d37706b73c2b8c");

   const auto cookie_secret = std::vector<uint8_t>(32, 0x5A);
   const std::string network_identity = "test-peer";
   const auto cookie_validation_time = std::chrono::system_clock::time_point(std::chrono::seconds(1767225600));

   /*
    * The second ClientHello (without its handshake message header) echoing a
    * stateless cookie in a "cookie" extension, and the HelloRetryRequest that
    * was reconstructed from the verified cookie. Both were rendered from the
    * client_hello_no_psk above with a fixed set of cookie parameters: a
    * secret of thirty-two 0x5A bytes, the client identity "test-peer", an
    * issuance timestamp of 2026-01-01 00:00:00 UTC, and the ciphersuite
    * TLS_AES_128_GCM_SHA256. The cookie therefore conveys the SHA-256 hash of
    * the initial ClientHello (i.e. sha256_full_ch_no_psk). The trailing 92
    * bytes of the second ClientHello make up its "cookie" extension.
    */
   const auto client_hello_with_cookie = Botan::hex_decode(
      /* 01 00 01 1c - handshake message header */
      "03 03 cb 34 ec b1 e7 81 63 ba 1c 38 c6 da cb 19 6a 6d ff a2"
      "1a 8d 99 12 ec 18 a2 ef 62 83 02 4d ec e7 00 00 06 13 01 13"
      "03 13 02 01 00 00 ed 00 00 00 0b 00 09 00 00 06 73 65 72 76"
      "65 72 ff 01 00 01 00 00 0a 00 14 00 12 00 1d 00 17 00 18 00"
      "19 01 00 01 01 01 02 01 03 01 04 00 23 00 00 00 33 00 26 00"
      "24 00 1d 00 20 99 38 1d e5 60 e4 bd 43 d2 3d 8e 43 5a 7d ba"
      "fe b3 c0 6e 51 c1 3c ae 4d 54 13 69 1e 52 9a af 2c 00 2b 00"
      "03 02 03 04 00 0d 00 20 00 1e 04 03 05 03 06 03 02 03 08 04"
      "08 05 08 06 04 01 05 01 06 01 02 01 04 02 05 02 06 02 02 02"
      "00 2d 00 02 01 01 00 1c 00 02 40 01 00 2c 00 58 00 56 01 00"
      "00 13 01 00 00 00 00 69 55 b9 00 00 00 00 00 00 00 00 00 20"
      "4d b2 55 f3 0d a0 9a 40 7c 84 17 20 be 83 1a 06 a5 aa 9b 36"
      "62 a5 f4 42 67 d3 77 06 b7 3c 2b 8c 26 80 9a dc 8e 54 38 fd"
      "e4 99 1f 24 b6 9e 58 26 f0 1b c5 f1 38 f1 83 c9 8c 28 e8 08"
      "70 9d 86 23");

   const auto stateless_hello_retry_request = Botan::hex_decode(
      /* 02 00 00 8a - handshake message header */
      "03 03 cf 21 ad 74 e5 9a 61 11 be 1d 8c 02 1e 65 b8 91 c2 a2"
      "11 16 7a bb 8c 5e 07 9e 09 e2 c8 a8 33 9c 00 13 01 00 00 62"
      "00 2b 00 02 03 04 00 2c 00 58 00 56 01 00 00 13 01 00 00 00"
      "00 69 55 b9 00 00 00 00 00 00 00 00 00 20 4d b2 55 f3 0d a0"
      "9a 40 7c 84 17 20 be 83 1a 06 a5 aa 9b 36 62 a5 f4 42 67 d3"
      "77 06 b7 3c 2b 8c 26 80 9a dc 8e 54 38 fd e4 99 1f 24 b6 9e"
      "58 26 f0 1b c5 f1 38 f1 83 c9 8c 28 e8 08 70 9d 86 23");

   /*
    * Mimic the stateless server flow on the rendered data: verify the cookie
    * in the second ClientHello (with the very parameters it was rendered
    * with) and reconstruct the HelloRetryRequest from it. Note that only a
    * HelloRetryRequest reconstructed from a verified cookie carries the
    * initial ClientHello's hash; one parsed off the wire does not.
    */
   const auto reconstruct_stateless_hello_retry_request = [&]() -> Hello_Retry_Request {
      const auto ch1 = std::get<Client_Hello_13>(Client_Hello_13::parse(client_hello_no_psk, TLS_Flavor::TLS));
      const auto ch2 = std::get<Client_Hello_13>(Client_Hello_13::parse(client_hello_with_cookie, TLS_Flavor::TLS));

      const auto cookie = Stateless_Hello_Retry_Cookie::parse_and_verify(
         ch2, network_identity, cookie_secret, cookie_validation_time, std::nullopt, TLS_Flavor::TLS);
      return Hello_Retry_Request::reconstruct(cookie, ch1.session_id());
   };

   return {
      CHECK("trying to get 'previous' or 'current' with invalid state",
            [](Test::Result& result) {
               result.test_throws<Botan::Invalid_State>("previous throws invalid state exception",
                                                        [] { Transcript_Hash_State(TLS_Flavor::TLS).previous(); });

               result.test_throws<Botan::Invalid_State>("current throws invalid state exception",
                                                        [] { Transcript_Hash_State(TLS_Flavor::TLS).current(); });
            }),

      CHECK("update without an algorithm",
            [](Test::Result& result) {
               Transcript_Hash_State h(TLS_Flavor::TLS);
               result.test_no_throw("update is successful", [&] {
                  const auto [header, msg] = make_header_and_msg(Handshake_Type::EncryptedExtensions, "baadbeef");
                  h.update(header, msg);
               });
               result.test_throws<Botan::Invalid_State>("previous throws invalid state exception",
                                                        [&] { h.previous(); });
               result.test_throws<Botan::Invalid_State>("current throws invalid state exception", [&] { h.current(); });
            }),

      CHECK("cannot change algorithm",
            [](Test::Result& result) {
               Transcript_Hash_State h(TLS_Flavor::TLS);
               result.test_no_throw("initial set is successful", [&] { h.set_algorithm("SHA-256"); });
               result.test_no_throw("resetting is successful (NOOP)", [&] { h.set_algorithm("SHA-256"); });
               result.test_throws<Botan::Invalid_State>("set_algorithm throws invalid state exception",
                                                        [&] { h.set_algorithm("SHA-384"); });

               Transcript_Hash_State h2(TLS_Flavor::TLS, "SHA-256");
               result.test_no_throw("resetting is successful (NOOP)", [&] { h2.set_algorithm("SHA-256"); });
               result.test_throws<Botan::Invalid_State>("set_algorithm throws invalid state exception",
                                                        [&] { h2.set_algorithm("SHA-384"); });
            }),

      CHECK("update and result retrieval (algorithm is set)",
            [&](Test::Result& result) {
               Transcript_Hash_State h(TLS_Flavor::TLS, "SHA-256");

               const auto [header, msg] = make_header_and_msg(Handshake_Type::EncryptedExtensions, "baadbeef");
               h.update(header, msg);
               result.test_throws<Botan::Invalid_State>("previous throws invalid state exception",
                                                        [&] { h.previous(); });
               result.test_bin_eq("c = SHA-256(baadbeef)",
                                  h.current(),
                                  reference_hash({{Handshake_Type::EncryptedExtensions, "baadbeef"}}));

               const auto [header2, msg2] = make_header_and_msg(Handshake_Type::Certificate, "600df00d");
               h.update(header2, msg2);
               result.test_bin_eq("p = SHA-256(baadbeef)",
                                  h.previous(),
                                  reference_hash({{Handshake_Type::EncryptedExtensions, "baadbeef"}}));
               result.test_bin_eq("c = SHA-256(deadbeef | goodfood)",
                                  h.current(),
                                  reference_hash({{Handshake_Type::EncryptedExtensions, "baadbeef"},
                                                  {Handshake_Type::Certificate, "600df00d"}}));
            }),

      CHECK("update and result retrieval (deferred algorithm specification)",
            [&](Test::Result& result) {
               Transcript_Hash_State h(TLS_Flavor::TLS);

               const auto [header, msg] = make_header_and_msg(Handshake_Type::EncryptedExtensions, "baadbeef");
               h.update(header, msg);
               h.set_algorithm("SHA-256");

               result.test_throws<Botan::Invalid_State>("previous throws invalid state exception",
                                                        [&] { h.previous(); });
               result.test_bin_eq("c = SHA-256(baadbeef)",
                                  h.current(),
                                  reference_hash({{Handshake_Type::EncryptedExtensions, "baadbeef"}}));
            }),

      CHECK("update and result retrieval (deferred algorithm specification multiple updates)",
            [&](Test::Result& result) {
               Transcript_Hash_State h(TLS_Flavor::TLS);

               const auto [header, msg] = make_header_and_msg(Handshake_Type::EncryptedExtensions, "baadbeef");
               const auto [header2, msg2] = make_header_and_msg(Handshake_Type::Certificate, "600df00d");
               h.update(header, msg);
               h.update(header2, msg2);
               h.set_algorithm("SHA-256");

               result.test_bin_eq("c = SHA-256(baadbeef | goodfood)",
                                  h.current(),
                                  reference_hash({{Handshake_Type::EncryptedExtensions, "baadbeef"},
                                                  {Handshake_Type::Certificate, "600df00d"}}));
            }),

      CHECK("cloning creates independent transcript_hash instances",
            [&](Test::Result& result) {
               Transcript_Hash_State h1(TLS_Flavor::TLS, "SHA-256");

               const auto [header1, msg1] = make_header_and_msg(Handshake_Type::EncryptedExtensions, "baadbeef");
               h1.update(header1, msg1);
               const auto [header2, msg2] = make_header_and_msg(Handshake_Type::Certificate, "600df00d");
               h1.update(header2, msg2);

               const auto h2 = h1.clone();
               result.test_bin_eq("c1 = SHA-256(baadbeef | goodfood)",
                                  h1.current(),
                                  reference_hash({{Handshake_Type::EncryptedExtensions, "baadbeef"},
                                                  {Handshake_Type::Certificate, "600df00d"}}));
               result.test_bin_eq("c2 = SHA-256(baadbeef | goodfood)",
                                  h2.current(),
                                  reference_hash({{Handshake_Type::EncryptedExtensions, "baadbeef"},
                                                  {Handshake_Type::Certificate, "600df00d"}}));

               const auto [header3, msg3] = make_header_and_msg(Handshake_Type::CertificateVerify, "cafed00d");
               h1.update(header3, msg3);
               result.test_bin_eq("c1 = SHA-256(baadbeef | goodfood | cafedude)",
                                  h1.current(),
                                  reference_hash({{Handshake_Type::EncryptedExtensions, "baadbeef"},
                                                  {Handshake_Type::Certificate, "600df00d"},
                                                  {Handshake_Type::CertificateVerify, "cafed00d"}}));
               result.test_bin_eq("c2 = SHA-256(baadbeef | goodfood)",
                                  h2.current(),
                                  reference_hash({{Handshake_Type::EncryptedExtensions, "baadbeef"},
                                                  {Handshake_Type::Certificate, "600df00d"}}));
            }),

      CHECK("recreation after hello retry request",
            [&](Test::Result& result) {
               const auto hrr = wire_hello_retry_request();
               const auto serialized_hrr = hrr.serialize();

               const auto [header1, msg1] = make_header_and_msg(Handshake_Type::ClientHello, client_hello_no_psk);
               const auto [header2, msg2] = make_header_and_msg(hrr.wire_type(), serialized_hrr);

               Transcript_Hash_State h(TLS_Flavor::TLS);
               h.update(header1, msg1);
               h.update(header2, msg2);

               // The ciphersuite of the HelloRetryRequest (TLS_AES_128_GCM_SHA256)
               // determines the hash algorithm to be used. Replaying the
               // buffered messages reveals the hash of the initial ClientHello
               // as the previous transcript hash.
               h.set_algorithm("SHA-256");
               const auto ch1_hash = h.previous();

               // The stateful respawn (as performed on the client) replaces the
               // transcript hash with a synthetic "message_hash" message
               // conveying the initial ClientHello's hash, followed by the
               // HelloRetryRequest itself.
               h.respawn_after_hello_retry_request(hrr, ch1_hash);

               // RFC 8446 4.4.1
               const auto hash_of_client_hello = Botan::hex_encode(
                  reference_hash({{Handshake_Type::ClientHello, Botan::hex_encode(client_hello_no_psk)}}));
               result.test_bin_eq("transcript hash of hello retry request",
                                  h.current(),
                                  reference_hash({{Handshake_Type::MessageHash, hash_of_client_hello},
                                                  {hrr.wire_type(), Botan::hex_encode(serialized_hrr)}}));
               result.test_bin_eq("previous hash is the synthetic message hash",
                                  h.previous(),
                                  reference_hash({{Handshake_Type::MessageHash, hash_of_client_hello}}));
            }),

      CHECK("truncated transcript hash in client hellos with PSK",
            [&](Test::Result& result) {
               Transcript_Hash_State h1(TLS_Flavor::TLS);

               const size_t truncation_mark = 473;
               auto truncated_ch = psk_client_hello;
               truncated_ch.resize(truncation_mark);

               const auto [header, msg] = make_header_and_msg(Handshake_Type::ClientHello, psk_client_hello);
               h1.update(header, msg);
               h1.set_algorithm("SHA-256");

               result.test_bin_eq("truncated hash", h1.truncated(), sha256_truncated_ch);
               result.test_bin_eq("current hash", h1.current(), sha256_full_ch);

               // truncated hash is cleared as soon as new messages are read
               const auto [header2, msg2] = make_header_and_msg(Handshake_Type::ServerHello, "c0cac01a");
               h1.update(header2, msg2);
               result.test_throws("truncated hash is cleared", [&] { h1.truncated(); });
            }),

      CHECK("transcript hash is not truncated for client hellos without PSK",
            [&](Test::Result& result) {
               Transcript_Hash_State h(TLS_Flavor::TLS, "SHA-256");

               const auto [header1, msg1] = make_header_and_msg(Handshake_Type::ClientHello, client_hello_no_psk);
               h.update(header1, msg1);

               result.test_throws("no truncated hash for non-PSK client hello", [&] { h.truncated(); });
               result.test_bin_eq("current hash is over the full client hello", h.current(), sha256_full_ch_no_psk);

               // subsequent messages must not change that
               const auto [header2, msg2] = make_header_and_msg(Handshake_Type::ServerHello, "c0cac01a");
               h.update(header2, msg2);
               result.test_throws("truncated hash is still unavailable", [&] { h.truncated(); });
            }),

      CHECK("client hello without PSK clears the truncated hash",
            [&](Test::Result& result) {
               Transcript_Hash_State h(TLS_Flavor::TLS, "SHA-256");

               const auto [header1, msg1] = make_header_and_msg(Handshake_Type::ClientHello, psk_client_hello);
               h.update(header1, msg1);
               result.test_bin_eq("truncated hash", h.truncated(), sha256_truncated_ch);

               const auto [header2, msg2] = make_header_and_msg(Handshake_Type::ClientHello, client_hello_no_psk);
               h.update(header2, msg2);
               result.test_throws("truncated hash is cleared", [&] { h.truncated(); });
            }),

      CHECK("respawning requires the initial ClientHello hash",
            [&](Test::Result& result) {
               const auto hrr = wire_hello_retry_request();

               const auto [header, msg] = make_header_and_msg(Handshake_Type::ClientHello, client_hello_no_psk);
               const auto [hrr_header, hrr_msg] = make_header_and_msg(hrr.wire_type(), hrr.serialize());

               Transcript_Hash_State h(TLS_Flavor::TLS);
               h.update(header, msg);
               h.update(hrr_header, hrr_msg);

               // A respawn requires the transcript state to have consumed all
               // received messages (typically via `set_algorithm()` once the hash
               // algorithm became known).
               result.test_throws<Botan::Invalid_State>("respawn with unprocessed messages throws", [&] {
                  h.respawn_after_hello_retry_request(hrr, std::span<const uint8_t>{});
               });

               // Once the messages were consumed, the hash of the initial
               // ClientHello is available as the previous transcript hash.
               h.set_algorithm("SHA-256");
               const auto ch1_hash =
                  reference_hash({{Handshake_Type::ClientHello, Botan::hex_encode(client_hello_no_psk)}});
               result.test_bin_eq("previous hash covers the initial ClientHello only", h.previous(), ch1_hash);

               // A HelloRetryRequest that does not carry the initial ClientHello
               // hash (e.g. freshly parsed off the wire) cannot respawn the
               // transcript hash on its own.
               result.test_throws<Botan::Invalid_State>("respawn without hash source throws",
                                                        [&] { h.respawn_after_hello_retry_request(hrr); });

               // ... and a failed respawn attempt leaves the state untouched
               result.test_bin_eq("state is unaffected",
                                  h.current(),
                                  reference_hash({{Handshake_Type::ClientHello, Botan::hex_encode(client_hello_no_psk)},
                                                  {hrr.wire_type(), Botan::hex_encode(hrr.serialize())}}));
            }),

      CHECK("stateless recreation after hello retry request matches the stateful recreation",
            [&](Test::Result& result) {
               const auto ch1_hash =
                  reference_hash({{Handshake_Type::ClientHello, Botan::hex_encode(client_hello_no_psk)}});

               // A HelloRetryRequest that was reconstructed from a verified
               // stateless cookie carries the hash of the initial ClientHello
               // and is byte-exact with the rendered HelloRetryRequest.
               const auto hrr = reconstruct_stateless_hello_retry_request();
               result.test_bin_eq("reconstruction matches the rendered HelloRetryRequest",
                                  hrr.serialize(),
                                  stateless_hello_retry_request);

               const auto [ch1_header, ch1_msg] = make_header_and_msg(Handshake_Type::ClientHello, client_hello_no_psk);
               const auto [hrr_header, hrr_msg] = make_header_and_msg(hrr.wire_type(), stateless_hello_retry_request);
               const auto [ch2_header, ch2_msg] = make_header_and_msg(Handshake_Type::ClientHello, psk_client_hello);

               // The stateful reference: CH1 and the HelloRetryRequest are
               // processed, then the transcript hash is respawned and CH2 is
               // folded in.
               Transcript_Hash_State stateful(TLS_Flavor::TLS);
               stateful.update(ch1_header, ch1_msg);
               stateful.update(hrr_header, hrr_msg);
               stateful.set_algorithm("SHA-256");
               const auto stateful_ch1_hash = stateful.previous();
               stateful.respawn_after_hello_retry_request(hrr, stateful_ch1_hash);
               stateful.update(ch2_header, ch2_msg);

               // The stateless variant: the CH1 hash is conveyed in the cookie
               // (and hence the reconstructed HelloRetryRequest), and a brand-new
               // transcript state holds only the cookie-bearing second ClientHello.
               Transcript_Hash_State stateless(TLS_Flavor::TLS);
               stateless.update(ch2_header, ch2_msg);
               stateless.respawn_after_stateless_hello_retry_request(hrr);

               result.test_bin_eq("current hashes match", stateless.current(), stateful.current());
               result.test_bin_eq("previous hashes match", stateless.previous(), stateful.previous());
               result.test_bin_eq(
                  "truncated hashes match (for PSK binder verification)", stateless.truncated(), stateful.truncated());

               // Both transcript hashes follow RFC 8446 4.4.1
               result.test_bin_eq("transcript hash matches RFC 8446 4.4.1",
                                  stateless.current(),
                                  reference_hash({{Handshake_Type::MessageHash, Botan::hex_encode(ch1_hash)},
                                                  {hrr.wire_type(), Botan::hex_encode(stateless_hello_retry_request)},
                                                  {Handshake_Type::ClientHello, Botan::hex_encode(psk_client_hello)}}));

               // Feeding further messages keeps the states in lockstep
               const auto [enc_exts_header, enc_exts_msg] =
                  make_header_and_msg(Handshake_Type::EncryptedExtensions, "baadbeef");
               stateful.update(enc_exts_header, enc_exts_msg);
               stateless.update(enc_exts_header, enc_exts_msg);
               result.test_bin_eq("states stay in lockstep", stateless.current(), stateful.current());
               result.test_throws("truncated hash is cleared in both states", [&] { stateless.truncated(); });
            }),

      CHECK("stateless recreation validates its inputs",
            [&](Test::Result& result) {
               const auto hrr = reconstruct_stateless_hello_retry_request();

               const auto [ch2_header, ch2_msg] = make_header_and_msg(Handshake_Type::ClientHello, psk_client_hello);

               result.test_throws<Botan::Invalid_State>("no second ClientHello received", [&] {
                  Transcript_Hash_State(TLS_Flavor::TLS).respawn_after_stateless_hello_retry_request(hrr);
               });

               result.test_throws<Botan::Invalid_State>("more than one message received", [&] {
                  Transcript_Hash_State h(TLS_Flavor::TLS);
                  h.update(ch2_header, ch2_msg);
                  h.update(ch2_header, ch2_msg);
                  h.respawn_after_stateless_hello_retry_request(hrr);
               });

               result.test_throws<Botan::Invalid_State>("respawn after the algorithm was set", [&] {
                  Transcript_Hash_State h(TLS_Flavor::TLS, "SHA-256");
                  h.update(ch2_header, ch2_msg);
                  h.respawn_after_stateless_hello_retry_request(hrr);
               });

               // A HelloRetryRequest that does not carry the initial
               // ClientHello hash (e.g. freshly parsed off the wire) cannot
               // respawn a stateless transcript hash.
               const auto wire_hrr = wire_hello_retry_request();
               result.test_throws("respawn with a HelloRetryRequest without CH1 hash throws", [&] {
                  Transcript_Hash_State h(TLS_Flavor::TLS);
                  h.update(ch2_header, ch2_msg);
                  h.respawn_after_stateless_hello_retry_request(wire_hrr);
               });
            }),
   };
}

}  // namespace

BOTAN_REGISTER_TEST_FN("tls", "tls_transcript_hash_13", transcript_hash);

}  // namespace Botan_Tests

#endif
