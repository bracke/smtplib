with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  POOL-* -- the connection pool (section 39): checkout/return reuse of a
--  verified session, POOL-001 (a returned desynchronized session is closed, not
--  re-idled), total + per-key capacity with FIFO waiting, idle-expiry and
--  max-age retirement against a manual clock, POOL-002 (exclusive leases: two
--  concurrent checkouts never get the same session), and deterministic shutdown.
--  Concurrency is driven by explicit protected synchronization (Await_Waiters,
--  events, an order counter) -- never by sleeps or timing.
package Pool_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Pool_Tests;
