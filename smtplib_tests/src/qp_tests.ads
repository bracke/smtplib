with AUnit.Test_Fixtures;
with AUnit.Test_Suites;

--  MIME-QP-* -- byte-exact quoted-printable with line accounting, trailing
--  whitespace, soft breaks, and text/binary modes (section 25).
package QP_Tests is
   type Fixture is new AUnit.Test_Fixtures.Test_Fixture with null record;

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite);
end QP_Tests;
