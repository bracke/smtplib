with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  SMTP-REPLY-* / SMTP-ENH-* -- streaming SMTP reply parser: single/multiline
--  replies, every fragmentation boundary, malformed and truncated input,
--  enhanced status codes, and multiple replies in one read (section 12).
package Reply_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Reply_Tests;
