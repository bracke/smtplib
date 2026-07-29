with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  SMTP-PREP-* / SMTP-PIPE-* / RCPT-* / SMTP-DATA-* / BDAT-* / SUBMIT-UNKNOWN-*
--  -- the SMTP transaction engine (sections 29-35), driven over the scripted
--  server. Covers deterministic preparation (SIZE/BODY/SMTPUTF8/DSN, DATA vs
--  BDAT, capability-generation binding), typed MAIL/RCPT parameters, bounded
--  pipelining with deterministic ledger mapping (SMTP-002) and partial-reply
--  preservation, per-recipient semantics with the Send_To_Accepted and
--  Require_All policies, the DATA and BDAT content engines, and the
--  retry-safety-critical delivery-confidence classification (TXN-004: Unknown is
--  never Accepted or Not_Accepted).
package Transaction_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Transaction_Tests;
