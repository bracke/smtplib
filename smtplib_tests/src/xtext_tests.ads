with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  XTEXT-* -- RFC 3461 xtext encode/decode byte-exact round-trips (section 11).
package Xtext_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Xtext_Tests;
