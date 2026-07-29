with Smoke_Tests;
with Core_Tests;
with Error_Tests;
with Limit_Tests;
with Diagnostics_Tests;
with Xtext_Tests;
with Address_Tests;
with Envelope_Tests;
with Base64_Tests;
with QP_Tests;
with Encoded_Word_Tests;
with Folding_Tests;
with Reply_Tests;
with Capability_Tests;
with Network_Tests;
with Server_Tests;
with Command_Tests;
with State_Machine_Tests;
with Data_Tests;
with Bdat_Tests;
with Header_Tests;
with Message_Source_Tests;
with Mime_Tests;
with Message_Tests;
with Serialization_Tests;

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
      Base64_Tests.Add_Tests (Result);
      QP_Tests.Add_Tests (Result);
      Encoded_Word_Tests.Add_Tests (Result);
      Folding_Tests.Add_Tests (Result);
      Reply_Tests.Add_Tests (Result);
      Capability_Tests.Add_Tests (Result);
      Network_Tests.Add_Tests (Result);
      Server_Tests.Add_Tests (Result);
      Command_Tests.Add_Tests (Result);
      State_Machine_Tests.Add_Tests (Result);
      Data_Tests.Add_Tests (Result);
      Bdat_Tests.Add_Tests (Result);
      Header_Tests.Add_Tests (Result);
      Message_Source_Tests.Add_Tests (Result);
      Mime_Tests.Add_Tests (Result);
      Message_Tests.Add_Tests (Result);
      Serialization_Tests.Add_Tests (Result);
      return Result;
   end Suite;
end All_Suites;
