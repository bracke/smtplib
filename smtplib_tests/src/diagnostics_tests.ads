with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  DIAG-* -- diagnostic event construction and the pure redaction filter
--  (sections 41 and 63).
package Diagnostics_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Diagnostics_Tests;
