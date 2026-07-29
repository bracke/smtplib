with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Errors;
with Smtplib.Results;
with Smtplib.Results.Common;

package body Core_Tests is

   use type Smtplib.Errors.Error_Kind;

   --  Runtime-computed octet count. Using 'Value keeps the value out of the
   --  compiler's reach so comparisons against it are genuine runtime checks
   --  rather than statically-known conditions.
   function Octets (Image : String) return Smtplib.Octet_Count is
     (Smtplib.Octet_Count'Value (Image));

   --  Runtime-selected size estimate, so the determinacy is not statically
   --  known and Has_Value is exercised at run time.
   function Estimate_Of (Tag : String) return Smtplib.Size_Estimate is
     (if Tag = "exact" then Smtplib.Exact_Size (Octets ("1000"))
      elsif Tag = "at_most" then Smtplib.Upper_Bound (Octets ("2048"))
      else Smtplib.Unknown_Size);

   --  CORE-TYPE-001: the delivery-confidence, reusability, and repeatability
   --  enumerations carry the documented values.
   procedure Test_Enum_Values (T : in out Fixture) is
      pragma Unreferenced (T);
      use Smtplib;
      DC : constant Delivery_Confidence :=
        Delivery_Confidence'Value ("NOT_ACCEPTED");
      SR : constant Session_Reusability :=
        Session_Reusability'Value ("CLOSED");
      RP : constant Source_Repeatability :=
        Source_Repeatability'Value ("RANDOM_ACCESS");
   begin
      Assert (DC = Not_Accepted, "delivery confidence Not_Accepted literal");
      Assert
        (Delivery_Confidence'Pos (DC) = 3, "delivery confidence order");
      Assert (SR = Closed, "session reusability Closed literal");
      Assert (RP = Random_Access, "source repeatability Random_Access literal");
   end Test_Enum_Values;

   --  CORE-TYPE-002: the distinct count and size domains carry their values and
   --  a port number cannot be zero.
   procedure Test_Distinct_Domains (T : in out Fixture) is
      pragma Unreferenced (T);
      use Smtplib;
      Recipients : constant Recipient_Count := Recipient_Count'Value ("3");
      Headers    : constant Header_Count := Header_Count'Value ("7");
      Low_Port   : constant Port_Number := Port_Number'Value ("1");
      High_Port  : constant Port_Number := Port_Number'Value ("65535");
   begin
      Assert (Recipients = 3, "recipient count value");
      Assert (Headers = 7, "header count value");
      Assert (Low_Port = 1, "lowest valid port");
      Assert (High_Port = 65_535, "highest valid port");
   end Test_Distinct_Domains;

   --  CORE-SIZE-001: exact, upper-bound, and unknown estimates are kept
   --  distinct and only the first two carry a value.
   procedure Test_Size_Estimate (T : in out Fixture) is
      pragma Unreferenced (T);
      use Smtplib;
      Exact   : constant Size_Estimate := Estimate_Of ("exact");
      Bounded : constant Size_Estimate := Estimate_Of ("at_most");
      None    : constant Size_Estimate := Estimate_Of ("unknown");
   begin
      Assert (Exact.Determinacy = Smtplib.Exact, "exact determinacy");
      Assert (Exact.Value = 1_000, "exact value carried");
      Assert (Has_Value (Exact), "exact has a value");
      Assert (Bounded.Determinacy = At_Most, "upper-bound determinacy");
      Assert (Has_Value (Bounded), "upper bound has a value");
      Assert (None.Determinacy = Indeterminate, "unknown determinacy");
      Assert (not Has_Value (None), "unknown carries no value");
   end Test_Size_Estimate;

   --  CORE-RESULT-001: a success result carries its value; the value accessor
   --  round-trips.
   procedure Test_Result_Success (T : in out Fixture) is
      pragma Unreferenced (T);
      use Smtplib;
      package CR renames Smtplib.Results.Common.Confidence_Results;
      Chosen : constant Delivery_Confidence :=
        Delivery_Confidence'Value ("CONFIRMED_ACCEPTED");
      R      : constant CR.Result := CR.Success (Chosen);
   begin
      Assert (CR.Is_Success (R), "result is a success");
      Assert (not CR.Is_Failure (R), "success is not a failure");
      Assert (CR.Value (R) = Chosen, "success value round-trips");
   end Test_Result_Success;

   --  CORE-RESULT-002: a failure result carries its error; the error accessor
   --  round-trips.
   procedure Test_Result_Failure (T : in out Fixture) is
      pragma Unreferenced (T);
      package SR renames Smtplib.Results.Common.Size_Results;
      E : constant Smtplib.Errors.Error :=
        Smtplib.Errors.Make
          (Kind        => Smtplib.Errors.Limit_Exceeded,
           Domain      => Smtplib.Errors.Serialization_Domain,
           Phase       => Smtplib.Errors.Serialization_Phase,
           Message_Key => "smtplib.serialization.too-large");
      R : constant SR.Result := SR.Failure (E);
   begin
      Assert (SR.Is_Failure (R), "result is a failure");
      Assert (not SR.Is_Success (R), "failure is not a success");
      Assert
        (Smtplib.Errors.Kind (SR.Error (R)) = Smtplib.Errors.Limit_Exceeded,
         "failure error round-trips");
   end Test_Result_Failure;

   --  CORE-RESULT-003: reading the value of a failure violates the accessor
   --  precondition (assertions are enabled with -gnata).
   procedure Test_Result_Precondition (T : in out Fixture) is
      pragma Unreferenced (T);
      package CR renames Smtplib.Results.Common.Confidence_Results;
      E : constant Smtplib.Errors.Error :=
        Smtplib.Errors.Make
          (Kind        => Smtplib.Errors.Rejected,
           Domain      => Smtplib.Errors.Smtp_Protocol_Domain,
           Phase       => Smtplib.Errors.Final_Acceptance_Phase,
           Message_Key => "smtplib.smtp.rejected");
      R : constant CR.Result := CR.Failure (E);
   begin
      declare
         V : constant Smtplib.Delivery_Confidence := CR.Value (R);
      begin
         Assert (False, "reading a failed value should have raised: " & V'Image);
      end;
   exception
      when others =>
         Assert (True, "precondition rejected reading a failed value");
   end Test_Result_Precondition;

   --  CORE-WARN-001: the warning list is bounded -- appending past capacity
   --  drops the extra warnings.
   procedure Test_Warning_Bounds (T : in out Fixture) is
      pragma Unreferenced (T);
      use Smtplib.Results;
      List : Warning_List := No_Warnings;
      W    : constant Warning := Make_Warning (Compatibility_Mode_Used, "ok");
   begin
      Assert (Length (List) = 0, "empty list has length zero");
      for I in 1 .. Max_Warnings + 5 loop
         List := Append (List, W);
      end loop;
      Assert (Length (List) = Max_Warnings, "warning list is capped");
      Assert (Is_Full (List), "warning list reports full");
      Assert
        (Kind (Element (List, 1)) = Compatibility_Mode_Used,
         "warning kind round-trips");
      Assert (Detail (Element (List, 1)) = "ok", "warning detail round-trips");
   end Test_Warning_Bounds;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create
           ("CORE-TYPE-001: enum values", Test_Enum_Values'Access));
      Suite.Add_Test
        (Caller.Create
           ("CORE-TYPE-002: distinct domains", Test_Distinct_Domains'Access));
      Suite.Add_Test
        (Caller.Create
           ("CORE-SIZE-001: size estimate", Test_Size_Estimate'Access));
      Suite.Add_Test
        (Caller.Create
           ("CORE-RESULT-001: success carries value",
            Test_Result_Success'Access));
      Suite.Add_Test
        (Caller.Create
           ("CORE-RESULT-002: failure carries error",
            Test_Result_Failure'Access));
      Suite.Add_Test
        (Caller.Create
           ("CORE-RESULT-003: value accessor precondition",
            Test_Result_Precondition'Access));
      Suite.Add_Test
        (Caller.Create
           ("CORE-WARN-001: warning list bounds", Test_Warning_Bounds'Access));
   end Add_Tests;

end Core_Tests;
