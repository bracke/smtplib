--  Submission_Tests -- AUnit suite for Phase 17: configuration, submission, the
--  retry policy, the unsafe API, and the default random backend.
with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

package Submission_Tests is

   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);

end Submission_Tests;
