with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  ERR-* -- structured error construction, accessors, arguments, flags, and the
--  bounded causal chain (section 8).
package Error_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Error_Tests;
