with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  SMTP-STATE-* -- the SMTP client protocol state machine (section 27): the
--  legal transition table (connection, greeting, transaction, BDAT, quit) and
--  rejection of every illegal transition BEFORE any wire write (invariant
--  SMTP-001), plus the coarse public projection.
package State_Machine_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end State_Machine_Tests;
