with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  SRV-* -- the scripted SMTP server harness driven end to end: a greeting and
--  EHLO exchange parsed by the Phase-4 reply parser fed FROM the scripted
--  connection, premature closure surfacing as an incomplete reply, STARTTLS,
--  DATA and BDAT capture, authentication-response capture, partial recipient
--  acceptance, reply floods, server 421 shutdown, slow-peer delivery, and
--  connection reuse across transactions (section 50).
package Server_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Server_Tests;
