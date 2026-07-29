with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  MIME-FOLD-* -- RFC 5322 grammar-aware deterministic header folding, with
--  failure instead of illegal folding (section 25).
package Folding_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Folding_Tests;
