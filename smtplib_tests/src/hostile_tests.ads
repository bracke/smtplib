with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  HOSTILE-* -- the full session / transaction / auth stack (and the parsers
--  where a bound lives) driven against a scripted server exhibiting each hostile
--  behaviour (section 51). Every scenario asserts the security envelope: bounded
--  loops and allocation (no runaway), no exception escape (a structured
--  result/error instead), no leaked session or spool or secret, a stable outcome
--  classification, and close-on-uncertainty (a desynced session is never reused).
package Hostile_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Hostile_Tests;
