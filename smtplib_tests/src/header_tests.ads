with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  HDR-* -- typed header API: header-name and semantic-value validation, typed
--  standard fields, singleton multiplicity, message-id structure, safe custom
--  fields, the opaque-field escape hatch, and limit enforcement (section 18).
package Header_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Header_Tests;
