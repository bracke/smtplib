with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  SMTP-DATA-* -- the DATA transformer (section 33): dot transparency, CRLF
--  canonicalization, the terminator, buffer-boundary invariance across every
--  split, empty content, cancellation at each state, sink failure at each
--  output position, and an end-to-end round-trip through the scripted server.
package Data_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Data_Tests;
