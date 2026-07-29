with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  BDAT-* -- BDAT chunk framing (section 34): exact-length framing, the LAST
--  marker, the zero-length final chunk, opaque (no dot-stuffing) payloads, and
--  chunk/reply correlation driven end-to-end through the scripted server,
--  including chunk rejection and loss (unknown acceptance).
package Bdat_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Bdat_Tests;
