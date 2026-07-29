--  Default_Tls_Tests -- the default TLS backend is an honest, fail-closed seam.
--
--  TLS-BACKEND-* proves that the placeholder TLS backend never pretends: its
--  Establish fails closed and writes no octet, its capability query reports TLS
--  unsupported, and a TLS-requiring configuration that relies only on it is
--  rejected at finalize time.
with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

package Default_Tls_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Default_Tls_Tests;
