with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  MSG-* / BCC-* / DERIVE-* -- the message builder, the immutable finalized
--  message, the retry-stability freeze of Date / Message-ID / MIME boundaries
--  (invariant MIME-003), and explicit envelope derivation (section 22).
package Message_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Message_Tests;
