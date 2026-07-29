with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  SRC-* -- message sources (section 20): the Content_Source contract (SRC-002
--  no endless zero-byte reads, SRC-001 stable capability declarations), the
--  built-in memory / UTF-8 text / empty / file / callback sources, single-use
--  ownership, the file-consistency policies, the serialized-message source and
--  its four validation modes, and composition with the DATA wire path.
package Message_Source_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Message_Source_Tests;
