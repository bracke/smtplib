with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  SMTP-OPEN-* / SMTP-STATE-* / SMTP-REUSE-* -- the SMTP session engine
--  (sections 27, 28, 37): the ordered open sequence over the scripted server and
--  the TLS double (plaintext, implicit-TLS, STARTTLS, auto-auth, greeting/EHLO
--  failures, cancellation, HELO fallback, proxy), the in-session operations
--  (RSET, NOOP, QUIT), and the safety-critical reuse classification
--  (SMTP-REUSE-001: a desynchronized/uncertain session is never Reusable;
--  SMTP-OPEN-001: auth only after the final post-TLS EHLO).
package Session_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Session_Tests;
