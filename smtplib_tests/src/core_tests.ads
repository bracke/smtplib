with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  CORE-* -- foundational scalar domains, size estimates, and the results and
--  warning pattern (sections 7 and 8).
package Core_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Core_Tests;
