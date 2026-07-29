with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;

package body Smoke_Tests is

   --  CORE-SMOKE-001: the library links and exposes a non-empty version.
   procedure Test_Library_Version (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert
        (Smtplib.Library_Version'Length > 0,
         "the library version string is non-empty");
   end Test_Library_Version;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create
           ("CORE-SMOKE-001: library version present",
            Test_Library_Version'Access));
   end Add_Tests;

end Smoke_Tests;
