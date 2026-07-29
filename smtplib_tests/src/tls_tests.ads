with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  TLS-STARTTLS-* / TLS-VERIFY-* -- the backend-neutral TLS settings and
--  metadata, and the fail-closed STARTTLS orchestration driven through the
--  scripted server and the scripted TLS backend double (section 15).
package Tls_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Tls_Tests;
