with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  ENV-* / DSN-* -- envelope construction, reverse/forward paths, recipient
--  identity, order and duplicates, and the DSN model (section 11).
package Envelope_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Envelope_Tests;
