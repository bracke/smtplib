with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  LIMIT-* -- resource-limit profiles and validation of inconsistent
--  relationships (section 9).
package Limit_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Limit_Tests;
