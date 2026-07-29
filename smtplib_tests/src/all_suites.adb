with Smoke_Tests;
with Core_Tests;
with Error_Tests;
with Limit_Tests;
with Diagnostics_Tests;
with Xtext_Tests;
with Address_Tests;
with Envelope_Tests;

package body All_Suites is
   function Suite return AUnit.Test_Suites.Access_Test_Suite is
      Result : constant AUnit.Test_Suites.Access_Test_Suite :=
        AUnit.Test_Suites.New_Suite;
   begin
      Smoke_Tests.Add_Tests (Result);
      Core_Tests.Add_Tests (Result);
      Error_Tests.Add_Tests (Result);
      Limit_Tests.Add_Tests (Result);
      Diagnostics_Tests.Add_Tests (Result);
      Xtext_Tests.Add_Tests (Result);
      Address_Tests.Add_Tests (Result);
      Envelope_Tests.Add_Tests (Result);
      return Result;
   end Suite;
end All_Suites;
