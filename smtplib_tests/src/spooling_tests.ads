with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  SEAL-* / SPOOL-* -- bounded spooling and message sealing (section 26).
--  Memory-only round-trip, the memory-then-file spill transition, secure
--  file-spool creation (exclusive create, unpredictable names, deterministic
--  cleanup on success and on failure), bounded over-limit failure with no leak,
--  the sealed-message contract (SER-004: read twice byte-identical, exact size,
--  repeatable), and the injected integrity seam detecting a tampered spool.
package Spooling_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Spooling_Tests;
