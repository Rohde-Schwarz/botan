/*
* TLS 1.3 Stateless HelloRetryRequest Cookie Tests
* (C) 2026 Jack Lloyd
*     2026 René Meusel - Rohde & Schwarz Networks and Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_TLS_13)

   #include <botan/exceptn.h>
   #include <botan/hex.h>
   #include <botan/tls_exceptn.h>
   #include <botan/tls_extensions_13.h>
   #include <botan/tls_messages_13.h>
   #include <botan/internal/tls_cookie_13.h>
   #include <chrono>

using namespace Botan::TLS;

namespace Botan_Tests {

namespace {

Test::Result test_tls13_stateless_cookie() {
   Test::Result result("TLS 1.3 stateless cookie");

   // A Client Hello without PSK (from RFC 8448), without its handshake message header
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

   // The SHA-256 transcript hash of the initial ClientHello (handshake message
   // header included)
   const auto sha256_full_ch_no_psk =
      Botan::hex_decode("4db255f30da09a407c841720be831a06a5aa9b3662a5f44267d37706b73c2b8c");

   const auto cookie_secret = std::vector<uint8_t>(32, 0x5A);
   const std::string network_identity = "test-peer";
   const auto cookie_validation_time = std::chrono::system_clock::time_point(std::chrono::seconds(1767225600));
   const std::chrono::seconds lifetime(60);

   /*
    * The second ClientHello (without its handshake message header) echoing a
    * stateless cookie in a "cookie" extension. It was rendered from the
    * client_hello_no_psk above with a fixed set of cookie parameters: a secret
    * of thirty-two 0x5A bytes, the client identity "test-peer", an issuance
    * timestamp of 2026-01-01 00:00:00 UTC, and the ciphersuite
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

   const auto ch1 = std::get<Client_Hello_13>(Client_Hello_13::parse(client_hello_no_psk, TLS_Flavor::TLS));
   const auto ch2 = std::get<Client_Hello_13>(Client_Hello_13::parse(client_hello_with_cookie, TLS_Flavor::TLS));

   // The cookie conveyed in the rendered second ClientHello's "cookie" extension
   const auto rendered_cookie = ch2.extensions().get<Cookie>()->get_cookie();

   /*
    * ::create() re-creates the cookie that was rendered into the second
    * ClientHello's "cookie" extension.
    */
   result.test_bin_eq("create() re-creates the rendered cookie",
                      Stateless_Hello_Retry_Cookie::create(ch1,
                                                           0x1301 /* TLS_AES_128_GCM_SHA256 */,
                                                           std::nullopt,
                                                           sha256_full_ch_no_psk,
                                                           network_identity,
                                                           cookie_secret,
                                                           cookie_validation_time,
                                                           TLS_Flavor::TLS),
                      rendered_cookie);

   /*
    * ::verify() accepts the rendered second ClientHello and detects tampering
    * with any of its input parameters.
    */
   result.test_is_true("the rendered second ClientHello verifies",
                       Stateless_Hello_Retry_Cookie::verify(
                          ch2, network_identity, cookie_secret, cookie_validation_time, std::nullopt, TLS_Flavor::TLS));

   // ... the client's network identity
   result.test_is_false("not good for another identity",
                        Stateless_Hello_Retry_Cookie::verify(
                           ch2, "someone-else", cookie_secret, cookie_validation_time, std::nullopt, TLS_Flavor::TLS));
   result.test_is_false("not good without an identity",
                        Stateless_Hello_Retry_Cookie::verify(
                           ch2, "", cookie_secret, cookie_validation_time, std::nullopt, TLS_Flavor::TLS));

   // ... the cookie secret
   result.test_is_false(
      "not good under another secret",
      Stateless_Hello_Retry_Cookie::verify(
         ch2, network_identity, std::vector<uint8_t>(32, 0xA5), cookie_validation_time, std::nullopt, TLS_Flavor::TLS));

   // ... the flavor it was issued for
   result.test_is_false(
      "not good as a DTLS cookie",
      Stateless_Hello_Retry_Cookie::verify(
         ch2, network_identity, cookie_secret, cookie_validation_time, std::nullopt, TLS_Flavor::DTLS));

   // ... the ClientHello's immutable content (i.e. the fingerprint input)
   auto mutated_client_hello = client_hello_with_cookie;
   mutated_client_hello[2 + 5] ^= 0x01;  // flip a byte in the hello random
   const auto mutated_ch2 = std::get<Client_Hello_13>(Client_Hello_13::parse(mutated_client_hello, TLS_Flavor::TLS));
   result.test_is_false(
      "a second ClientHello with a changed random",
      Stateless_Hello_Retry_Cookie::verify(
         mutated_ch2, network_identity, cookie_secret, cookie_validation_time, std::nullopt, TLS_Flavor::TLS));

   // ... a ClientHello that does not echo the cookie
   result.test_is_false(
      "a ClientHello without a cookie extension",
      Stateless_Hello_Retry_Cookie::verify(
         ch1, network_identity, cookie_secret, cookie_validation_time, std::nullopt, TLS_Flavor::TLS));

   // ... the passing of time
   result.test_is_true("good within its lifetime",
                       Stateless_Hello_Retry_Cookie::verify(ch2,
                                                            network_identity,
                                                            cookie_secret,
                                                            cookie_validation_time + std::chrono::seconds(30),
                                                            lifetime,
                                                            TLS_Flavor::TLS));
   result.test_is_true(
      "good at the end of its lifetime",
      Stateless_Hello_Retry_Cookie::verify(
         ch2, network_identity, cookie_secret, cookie_validation_time + lifetime, lifetime, TLS_Flavor::TLS));
   result.test_is_false(
      "expired a second later",
      Stateless_Hello_Retry_Cookie::verify(ch2,
                                           network_identity,
                                           cookie_secret,
                                           cookie_validation_time + lifetime + std::chrono::seconds(1),
                                           lifetime,
                                           TLS_Flavor::TLS));
   result.test_is_false(
      "not good for a clock far behind",
      Stateless_Hello_Retry_Cookie::verify(ch2,
                                           network_identity,
                                           cookie_secret,
                                           cookie_validation_time - lifetime - std::chrono::seconds(1),
                                           lifetime,
                                           TLS_Flavor::TLS));
   result.test_is_true("without a lifetime there is no expiry",
                       Stateless_Hello_Retry_Cookie::verify(ch2,
                                                            network_identity,
                                                            cookie_secret,
                                                            cookie_validation_time + std::chrono::hours(24 * 365),
                                                            std::nullopt,
                                                            TLS_Flavor::TLS));
   result.test_throws<Botan::Invalid_Argument>("a negative lifetime is rejected", [&] {
      Stateless_Hello_Retry_Cookie::verify(
         ch2, network_identity, cookie_secret, cookie_validation_time, std::chrono::seconds(-1), TLS_Flavor::TLS);
   });

   /*
    * ::parse_and_verify() reproduces the expected values.
    */
   result.test_throws<Botan::TLS::TLS_Exception>("does not work with the wrong secret", [&] {
      Stateless_Hello_Retry_Cookie::parse_and_verify(
         ch2, network_identity, std::vector<uint8_t>(32, 0xA5), cookie_validation_time, std::nullopt, TLS_Flavor::TLS);
   });

   const auto parsed = Stateless_Hello_Retry_Cookie::parse_and_verify(
      ch2, network_identity, cookie_secret, cookie_validation_time, std::nullopt, TLS_Flavor::TLS);

   result.test_is_true("flavor roundtrip", parsed.flavor() == TLS_Flavor::TLS);
   result.test_is_true("ciphersuite roundtrip", parsed.ciphersuite() == 0x1301);
   result.test_is_true("no key share requested", parsed.key_share_group() == std::nullopt);
   result.test_bin_eq("initial ClientHello hash roundtrip", parsed.initial_client_hello_hash(), sha256_full_ch_no_psk);
   result.test_bin_eq("raw cookie roundtrip", parsed.raw_cookie(), rendered_cookie);

   return result;
}

}  // namespace

BOTAN_REGISTER_TEST_FN("tls", "tls_stateless_cookie_13", test_tls13_stateless_cookie);

}  // namespace Botan_Tests

#endif
