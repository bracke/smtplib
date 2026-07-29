with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib.Errors;

package body Error_Tests is

   use Smtplib.Errors;

   --  ERR-MAKE-001: a constructed error round-trips its classification, key,
   --  and flags through the accessors.
   procedure Test_Construction (T : in out Fixture) is
      pragma Unreferenced (T);
      E : constant Error :=
        Make
          (Kind        => Malformed_Input,
           Domain      => Address_Domain,
           Phase       => Recipient_Phase,
           Message_Key => "smtplib.address.invalid-local-part",
           Transient   => False,
           Retryable   => False,
           Context     => "parsing recipient");
   begin
      Assert (Kind (E) = Malformed_Input, "kind round-trips");
      Assert (Domain (E) = Address_Domain, "domain round-trips");
      Assert (Phase (E) = Recipient_Phase, "phase round-trips");
      Assert
        (Message_Key (E) = "smtplib.address.invalid-local-part",
         "message key round-trips");
      Assert (Has_Context (E), "context present");
      Assert (Context (E) = "parsing recipient", "context round-trips");
      Assert (Argument_Count (E) = 0, "no arguments by default");
      Assert (Cause_Depth (E) = 0, "no causes by default");
   end Test_Construction;

   --  ERR-FLAG-001: transient and retryable classifications are carried
   --  independently.
   procedure Test_Flags (T : in out Fixture) is
      pragma Unreferenced (T);
      E : constant Error :=
        Make
          (Kind        => Timeout,
           Domain      => Network_Domain,
           Phase       => Connection_Phase,
           Message_Key => "smtplib.network.timeout",
           Transient   => True,
           Retryable   => True);
   begin
      Assert (Is_Transient (E), "transient flag set");
      Assert (Is_Retryable (E), "retryable flag set");
      Assert (not Has_Context (E), "no context when omitted");
   end Test_Flags;

   --  ERR-ARG-001: structured arguments round-trip by name and value.
   procedure Test_Arguments (T : in out Fixture) is
      pragma Unreferenced (T);
      E : constant Error :=
        With_Argument
          (With_Argument
             (Make
                (Kind        => Limit_Exceeded,
                 Domain      => Message_Domain,
                 Phase       => Preparation_Phase,
                 Message_Key => "smtplib.message.too-many-recipients"),
              Name  => "limit",
              Value => "100"),
           Name  => "actual",
           Value => "137");
   begin
      Assert (Argument_Count (E) = 2, "two arguments recorded");
      Assert (Argument_Name (E, 1) = "limit", "first arg name");
      Assert (Argument_Value (E, 1) = "100", "first arg value");
      Assert (Argument_Name (E, 2) = "actual", "second arg name");
      Assert (Argument_Value (E, 2) = "137", "second arg value");
   end Test_Arguments;

   --  ERR-ARG-002: the argument list is bounded -- extra arguments are dropped.
   procedure Test_Argument_Bounds (T : in out Fixture) is
      pragma Unreferenced (T);
      E : Error :=
        Make
          (Kind        => Internal_Error,
           Domain      => Internal_Domain,
           Phase       => Configuration_Phase,
           Message_Key => "smtplib.internal.overflow");
   begin
      for I in 1 .. Max_Arguments + 4 loop
         E := With_Argument (E, "n", "v");
      end loop;
      Assert (Argument_Count (E) = Max_Arguments, "argument list is capped");
   end Test_Argument_Bounds;

   --  ERR-CAUSE-001: a wrapped error records its cause, and the cause is
   --  readable as a standalone error.
   procedure Test_Causal_Chain (T : in out Fixture) is
      pragma Unreferenced (T);
      Inner : constant Error :=
        Make
          (Kind        => Unavailable,
           Domain      => Resolution_Domain,
           Phase       => Resolution_Phase,
           Message_Key => "smtplib.resolution.no-address");
      Outer : constant Error :=
        Caused_By
          (Make
             (Kind        => Unavailable,
              Domain      => Network_Domain,
              Phase       => Connection_Phase,
              Message_Key => "smtplib.network.connect-failed"),
           Inner);
   begin
      Assert (Cause_Depth (Outer) = 1, "one cause recorded");
      Assert
        (Message_Key (Cause (Outer, 1)) = "smtplib.resolution.no-address",
         "cause key readable");
      Assert
        (Domain (Cause (Outer, 1)) = Resolution_Domain,
         "cause domain readable");
   end Test_Causal_Chain;

   --  ERR-CAUSE-002: the causal chain depth is capped at Max_Cause_Depth even
   --  when errors are wrapped repeatedly.
   procedure Test_Causal_Depth_Cap (T : in out Fixture) is
      pragma Unreferenced (T);
      E : Error :=
        Make
          (Kind        => Internal_Error,
           Domain      => Internal_Domain,
           Phase       => Configuration_Phase,
           Message_Key => "smtplib.internal.base");
   begin
      for I in 1 .. Max_Cause_Depth + 6 loop
         E :=
           Caused_By
             (Make
                (Kind        => Internal_Error,
                 Domain      => Internal_Domain,
                 Phase       => Configuration_Phase,
                 Message_Key => "smtplib.internal.wrap"),
              E);
      end loop;
      Assert (Cause_Depth (E) = Max_Cause_Depth, "causal chain depth is capped");
   end Test_Causal_Depth_Cap;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create
           ("ERR-MAKE-001: construction round-trip", Test_Construction'Access));
      Suite.Add_Test
        (Caller.Create ("ERR-FLAG-001: transient/retryable", Test_Flags'Access));
      Suite.Add_Test
        (Caller.Create ("ERR-ARG-001: arguments round-trip",
         Test_Arguments'Access));
      Suite.Add_Test
        (Caller.Create ("ERR-ARG-002: argument bounds",
         Test_Argument_Bounds'Access));
      Suite.Add_Test
        (Caller.Create ("ERR-CAUSE-001: causal chain", Test_Causal_Chain'Access));
      Suite.Add_Test
        (Caller.Create ("ERR-CAUSE-002: causal depth cap",
         Test_Causal_Depth_Cap'Access));
   end Add_Tests;

end Error_Tests;
