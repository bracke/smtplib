with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  Smoke tests -- the Phase 0 liveness check. Proves the test harness links the
--  library and runs green. Real coverage lands as the domain layers appear.
package Smoke_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   --  CORE-SMOKE-001: the library version string is present and non-empty.
   procedure Test_Library_Version (T : in out Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Smoke_Tests;
