with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  CAP-* / CAP-DUP-* -- EHLO capability snapshots: known/unknown mix, ASCII
--  case-insensitive matching, order preservation, SIZE/AUTH typed parameters,
--  duplicate handling, and the post-STARTTLS generation transition (section 13).
package Capability_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Capability_Tests;
