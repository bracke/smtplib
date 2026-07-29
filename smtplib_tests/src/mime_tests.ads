with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  MIME-* -- the immutable bounded MIME entity tree (section 19): media types
--  and parameters, dispositions, transfer-encoding to transport-requirement
--  mapping, multipart structure and ordering, encapsulation, filename policy,
--  RFC 2231 parameter policy, structural limits, determinism, and SMTPUTF8
--  detection.
package Mime_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Mime_Tests;
