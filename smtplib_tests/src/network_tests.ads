with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  NET-* -- the backend-neutral network layer and the scripted-connection
--  double: Write_All full-slice and partial-failure semantics, idempotent
--  Close, fragmented reads, monotonic deadlines and cancellation through the
--  clock/token doubles, the bounded FIFO buffer, endpoint security never
--  inferred from a port, and the sequential address-racing driver (section 14).
package Network_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Network_Tests;
