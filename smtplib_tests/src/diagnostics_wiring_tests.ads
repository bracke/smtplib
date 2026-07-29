--  Diagnostics_Wiring_Tests -- DIAG-* / PROG-*: the Phase-19 diagnostic and
--  progress emission wiring over the scripted server (section 41, invariants
--  DIAG-001 and DIAG-002).
with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

package Diagnostics_Wiring_Tests is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);

end Diagnostics_Wiring_Tests;
