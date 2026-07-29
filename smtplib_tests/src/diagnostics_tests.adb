with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib.Errors;
with Smtplib.Diagnostics;

package body Diagnostics_Tests is

   use Smtplib.Diagnostics;
   use type Smtplib.Errors.Operation_Phase;

   --  Build a sample event with one public, one address, and one secret field.
   function Sample return Event is
   begin
      return With_Field
        (With_Field
           (With_Field
              (Make_Event (Recipient_Announced, Smtplib.Errors.Recipient_Phase),
               Name => "recipient_count", Value => "3"),
            Name        => "recipient",
            Value       => "alice@example.com",
            Sensitivity => Address_Field),
         Name        => "password",
         Value       => "hunter2",
         Sensitivity => Secret_Field);
   end Sample;

   --  DIAG-EVENT-001: an event round-trips its kind, phase, and fields.
   procedure Test_Event_Round_Trip (T : in out Fixture) is
      pragma Unreferenced (T);
      E : constant Event := Sample;
   begin
      Assert (Kind (E) = Recipient_Announced, "event kind round-trips");
      Assert
        (Phase (E) = Smtplib.Errors.Recipient_Phase, "event phase round-trips");
      Assert (Field_Count (E) = 3, "three fields recorded");
      Assert (Field_Name (E, 1) = "recipient_count", "public field name");
      Assert (Field_Value (E, 1) = "3", "public field value");
      Assert
        (Field_Sensitivity_Of (E, 2) = Address_Field,
         "address field sensitivity");
   end Test_Event_Round_Trip;

   --  DIAG-REDACT-001: Metadata_Minimal drops the address and secret values but
   --  keeps public metadata.
   procedure Test_Redact_Minimal (T : in out Fixture) is
      pragma Unreferenced (T);
      E : constant Event := Redact (Sample, Metadata_Minimal);
   begin
      Assert (Field_Value (E, 1) = "3", "public metadata preserved");
      Assert
        (Field_Value (E, 2) = Redaction_Marker, "address redacted under minimal");
      Assert
        (Field_Value (E, 3) = Redaction_Marker, "secret redacted under minimal");
   end Test_Redact_Minimal;

   --  DIAG-REDACT-002: Full_Except_Secrets keeps the address but still drops the
   --  secret.
   procedure Test_Redact_Full_Except_Secrets (T : in out Fixture) is
      pragma Unreferenced (T);
      E : constant Event := Redact (Sample, Full_Except_Secrets);
   begin
      Assert
        (Field_Value (E, 2) = "alice@example.com",
         "address kept under full-except-secrets");
      Assert
        (Field_Value (E, 3) = Redaction_Marker,
         "secret still redacted under full-except-secrets");
   end Test_Redact_Full_Except_Secrets;

   --  DIAG-REDACT-003: Redacted_Addresses drops the address and secret but is
   --  distinct from a full dump.
   procedure Test_Redact_Addresses (T : in out Fixture) is
      pragma Unreferenced (T);
      E : constant Event := Redact (Sample, Redacted_Addresses);
   begin
      Assert (Field_Value (E, 1) = "3", "public metadata preserved");
      Assert
        (Field_Value (E, 2) = Redaction_Marker, "address redacted");
      Assert
        (Field_Value (E, 3) = Redaction_Marker, "secret redacted");
   end Test_Redact_Addresses;

   --  DIAG-BOUND-001: the field list is bounded -- extra fields are dropped.
   procedure Test_Field_Bounds (T : in out Fixture) is
      pragma Unreferenced (T);
      E : Event := Make_Event (Session_Opened, Smtplib.Errors.Connection_Phase);
   begin
      for I in 1 .. Max_Fields + 3 loop
         E := With_Field (E, "n", "v");
      end loop;
      Assert (Field_Count (E) = Max_Fields, "field list is capped");
   end Test_Field_Bounds;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create
           ("DIAG-EVENT-001: event round-trip", Test_Event_Round_Trip'Access));
      Suite.Add_Test
        (Caller.Create
           ("DIAG-REDACT-001: metadata-minimal", Test_Redact_Minimal'Access));
      Suite.Add_Test
        (Caller.Create
           ("DIAG-REDACT-002: full-except-secrets",
            Test_Redact_Full_Except_Secrets'Access));
      Suite.Add_Test
        (Caller.Create
           ("DIAG-REDACT-003: redacted-addresses",
            Test_Redact_Addresses'Access));
      Suite.Add_Test
        (Caller.Create
           ("DIAG-BOUND-001: field bounds", Test_Field_Bounds'Access));
   end Add_Tests;

end Diagnostics_Tests;
