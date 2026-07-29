with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  SER-* -- serialization planning and the streaming RFC 5322 / MIME serializer
--  (sections 23, 24): byte-exact text/plain and text/html against fixtures,
--  encoded-word subjects, native-UTF-8 headers, multipart/alternative and
--  multipart/mixed with a base64 attachment, RFC 2231 long-parameter extended
--  encoding, Bcc omission, exact-size verification (counting sink == plan exact),
--  determinism (byte-stable output + identical fingerprint), non-exact size for
--  content-dependent encodings, canonical CRLF, the SER-003 framing separation
--  (no dot-stuffing in the bare output; dot-stuffed + terminated through the DATA
--  adapter), BDAT framing, source closure on a mid-stream sink failure,
--  cancellation, and the file sink.
package Serialization_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Serialization_Tests;
