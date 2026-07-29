with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  ADDR-* -- local parts, domains, literals, envelope mailboxes, paths, and
--  policy-driven comparison (section 10).
package Address_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end Address_Tests;
