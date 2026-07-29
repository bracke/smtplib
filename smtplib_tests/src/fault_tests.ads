with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  FAULT-* -- the fault-injection harness (section 51): failures injected at the
--  connection (read / write / partial write), the content source (mid-DATA read
--  failure), the octet sink (each output position during serialization),
--  cancellation, and deadline expiry, at each reachable protocol phase. Each
--  asserts graceful STRUCTURED handling with resource cleanup: exactly one
--  terminal outcome, every source and handle closed, no secret in any error, and
--  a safe reuse classification.
package Fault_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Fault_Tests;
