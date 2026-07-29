with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  MIME-B64-* -- byte-exact base64 encode/decode, streaming carry, validation
--  (section 25).
package Base64_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Base64_Tests;
