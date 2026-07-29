with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  AUTH-* / AUTH-PLAIN-* / AUTH-LOGIN-* / AUTH-SCRAM-* / AUTH-XOAUTH2-* /
--  AUTH-OAUTHBEARER-* / AUTH-CRAM-* -- the SASL mechanisms (against published
--  vectors), the selection policy, the secret holder, and the authentication
--  engine driven through the scripted server (section 17).
package Auth_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Auth_Tests;
