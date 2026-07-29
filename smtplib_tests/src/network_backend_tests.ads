--  Network_Backend_Tests -- the default network backend over real loopback
--  sockets (NET-BACKEND-*).
--
--  These tests exercise Smtplib.Backends.Default_Network end to end against a
--  local 127.0.0.1 listener bound to an ephemeral port: the connector connects
--  to it, bytes are exchanged both directions to prove Write_All's full-slice
--  contract and Read's round-trip, Close is shown idempotent, a connect to a
--  refused port yields a structured failure (never an exception), the resolver
--  turns localhost into a bounded loopback address list, and the capability
--  query is honest. Everything stays on loopback with explicit synchronisation;
--  no external network and no arbitrary sleeps.
with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

package Network_Backend_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Network_Backend_Tests;
