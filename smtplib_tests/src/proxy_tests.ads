with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  PROXY-CONNECT-* / PROXY-SOCKS5-* -- the bounded HTTP CONNECT and SOCKS5
--  tunnel negotiators driven through the scripted connection: success,
--  rejection, malformed / oversize replies, the cleartext-Basic policy, DNS
--  modes, target families, and credential redaction (section 16).
package Proxy_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Proxy_Tests;
