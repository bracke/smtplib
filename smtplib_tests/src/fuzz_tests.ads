with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  FUZZ-* -- deterministic, seeded mutation fuzzing of every smtplib parser
--  target (section 52). For ANY input a parser never raises, never over-reads,
--  always terminates, and returns a structured result; the harness is a pure
--  function of the fixed seeds in Fuzz_Support.Prng_Seeds and the recorded seed
--  corpus (tests/fixtures/hostile/fuzz_seeds.md), so any failure reproduces.
package Fuzz_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Fuzz_Tests;
