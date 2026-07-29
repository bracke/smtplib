with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  MIME-EW-* -- RFC 2047 encoded words: deterministic Q/B selection, legal
--  splitting, and never splitting a multibyte UTF-8 character (section 25).
package Encoded_Word_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Encoded_Word_Tests;
