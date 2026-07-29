with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  SMTP-CMD-* -- typed SMTP command framing (section 45): exact on-wire
--  serialization per verb, typed MAIL/RCPT paths, and the injection guard that
--  rejects any operand carrying CR, LF, or NUL, so no raw command can be
--  smuggled onto the wire.
package Command_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Command_Tests;
