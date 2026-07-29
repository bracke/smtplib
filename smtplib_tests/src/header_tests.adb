with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib.Addresses;
with Smtplib.Errors;
with Smtplib.Headers;         use Smtplib.Headers;
with Smtplib.Headers.Unsafe;
with Smtplib.Unsafe;

package body Header_Tests is

   package A renames Smtplib.Addresses;
   package E renames Smtplib.Errors;

   CR  : constant Character := Character'Val (13);
   LF  : constant Character := Character'Val (10);
   NUL : constant Character := Character'Val (0);

   function Key (Err : E.Error) return String is (E.Message_Key (Err));

   function Hmbox (S : String) return A.Header_Mailbox is
     (A.Value (A.Parse_Header_Mailbox (S)));

   function Haddr (S : String) return A.Header_Address is
     (A.From_Mailbox (Hmbox (S)));

   ---------------------------------------------------------------------------
   --  Header-name validation
   ---------------------------------------------------------------------------

   --  HDR-NAME-001: a well-formed custom name is accepted and stored verbatim.
   procedure Test_Name_Valid (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Name_Result := Make_Field_Name ("X-Custom-Header");
   begin
      Assert (Is_Success (R), "valid custom name accepted");
      Assert (Name_Text (Value (R)) = "X-Custom-Header", "spelling preserved");
   end Test_Name_Valid;

   --  HDR-NAME-002: colon, whitespace, control, and non-ASCII names rejected.
   procedure Test_Name_Invalid (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (not Is_Success (Make_Field_Name ("X:Bad")), "colon rejected");
      Assert (not Is_Success (Make_Field_Name ("X Bad")), "space rejected");
      Assert
        (not Is_Success (Make_Field_Name ("X" & NUL & "Bad")),
         "control rejected");
      Assert
        (not Is_Success (Make_Field_Name ("X" & Character'Val (233))),
         "non-ASCII rejected");
      Assert (not Is_Success (Make_Field_Name ("")), "empty name rejected");
      Assert
        (Key (Error (Make_Field_Name ("X:Bad"))) = "smtplib.header.invalid-name",
         "invalid-name key");
   end Test_Name_Invalid;

   --  HDR-NAME-003: a reserved name (a modeled field or a Content-* field) is
   --  rejected as a custom name.
   procedure Test_Name_Reserved (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Is_Reserved_Name ("from"), "From is reserved (case-insensitive)");
      Assert (Is_Reserved_Name ("Content-Type"), "Content-Type is reserved");
      Assert
        (Key (Error (Make_Field_Name ("Subject")))
           = "smtplib.header.reserved-name",
         "reserved custom name rejected");
   end Test_Name_Reserved;

   ---------------------------------------------------------------------------
   --  Semantic value validation (HDR-001)
   ---------------------------------------------------------------------------

   --  HDR-VAL-001: a value can never carry a line break or other control, and
   --  malformed UTF-8 is rejected.
   procedure Test_Value_Rejects (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (not Is_Success (Make_Semantic_Text ("a" & CR & "b")), "CR rejected");
      Assert (not Is_Success (Make_Semantic_Text ("a" & LF & "b")), "LF rejected");
      Assert
        (not Is_Success (Make_Semantic_Text ("a" & NUL & "b")), "NUL rejected");
      Assert
        (Key (Error (Make_Semantic_Text ("a" & CR)))
           = "smtplib.header.control-character",
         "control-character key");
      --  A lone 0xFF octet is never valid UTF-8.
      Assert
        (Key (Error (Make_Semantic_Text ("x" & Character'Val (16#FF#))))
           = "smtplib.header.invalid-utf8",
         "malformed UTF-8 rejected");
   end Test_Value_Rejects;

   --  HDR-VAL-002: a well-formed UTF-8 subject is accepted.
   procedure Test_Subject_Utf8 (T : in out Fixture) is
      pragma Unreferenced (T);
      --  "Cafe" with a combining/precomposed e-acute (U+00E9) as UTF-8 C3 A9.
      Utf8 : constant String :=
        "Caf" & Character'Val (16#C3#) & Character'Val (16#A9#);
      R    : constant Semantic_Result := Make_Semantic_Text (Utf8);
   begin
      Assert (Is_Success (R), "UTF-8 subject accepted");
      Assert (Text (Value (R)) = Utf8, "stored octet-for-octet");
   end Test_Subject_Utf8;

   ---------------------------------------------------------------------------
   --  From with multiple mailboxes
   ---------------------------------------------------------------------------

   --  HDR-FROM-001: From carries a list of one or more mailboxes; empty From is
   --  rejected.
   procedure Test_From_Multiple (T : in out Fixture) is
      pragma Unreferenced (T);
      L : Mailbox_List := Empty_Mailbox_List;
      R : Set_Result;
   begin
      L := Append (L, Hmbox ("Alice <alice@example.com>"));
      L := Append (L, Hmbox ("bob@example.com"));
      Assert (Count (L) = 2, "two mailboxes in the From list");

      R := Set_From (Empty_Set, L);
      Assert (Is_Success (R), "From with two mailboxes accepted");
      Assert (Has_From (Value (R)), "From present");
      Assert (Count (From (Value (R))) = 2, "both mailboxes retained");

      Assert
        (Key (Error (Set_From (Empty_Set, Empty_Mailbox_List)))
           = "smtplib.header.empty-from",
         "empty From rejected");
   end Test_From_Multiple;

   ---------------------------------------------------------------------------
   --  Singleton multiplicity (HDR-003)
   ---------------------------------------------------------------------------

   --  HDR-DUP-001: adding a second Date is rejected (singleton).
   procedure Test_Singleton_Date (T : in out Fixture) is
      pragma Unreferenced (T);
      D  : constant Header_Date :=
        Value (Make_Date (2026, Smtplib.Headers.July, 29, 12, 0));
      S1 : constant Header_Set := Value (Set_Date (Empty_Set, D));
      R2 : constant Set_Result := Set_Date (S1, D);
   begin
      Assert (Has_Date (S1), "first Date accepted");
      Assert (not Is_Success (R2), "second Date rejected");
      Assert
        (Key (Error (R2)) = "smtplib.header.duplicate-singleton",
         "duplicate-singleton key");
   end Test_Singleton_Date;

   ---------------------------------------------------------------------------
   --  Date validation
   ---------------------------------------------------------------------------

   --  HDR-DATE-001: a valid date is built; an impossible day is rejected.
   procedure Test_Date (T : in out Fixture) is
      pragma Unreferenced (T);
      Good : constant Date_Result :=
        Make_Date (2024, Smtplib.Headers.February, 29, 8, 30, 15, -300);
   begin
      Assert (Is_Success (Good), "leap-day 2024-02-29 valid");
      Assert (Day (Value (Good)) = 29, "day read back");
      Assert
        (Zone_Offset_Minutes (Value (Good)) = -300, "offset read back");
      --  2023 is not a leap year: Feb 29 is impossible.
      Assert
        (not Is_Success (Make_Date (2023, Smtplib.Headers.February, 29, 0, 0)),
         "non-leap Feb 29 rejected");
   end Test_Date;

   ---------------------------------------------------------------------------
   --  Message-ID structure
   ---------------------------------------------------------------------------

   --  HDR-MSGID-001: a message-id parses into its two halves; malformed forms
   --  are rejected.
   procedure Test_Message_Id (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Message_Id_Result :=
        Parse_Message_Id ("<abc123.def@mail.example.com>");
   begin
      Assert (Is_Success (R), "well-formed msg-id parses");
      Assert (Id_Left (Value (R)) = "abc123.def", "id-left");
      Assert (Id_Right (Value (R)) = "mail.example.com", "id-right");

      Assert (not Is_Success (Parse_Message_Id ("abc@x")), "no brackets rejected");
      Assert (not Is_Success (Parse_Message_Id ("<abc>")), "no '@' rejected");
      Assert
        (not Is_Success (Make_Message_Id ("a b", "x")),
         "space in id-left rejected");
      Assert
        (Key (Error (Parse_Message_Id ("<abc>")))
           = "smtplib.header.invalid-message-id",
         "invalid-message-id key");
   end Test_Message_Id;

   ---------------------------------------------------------------------------
   --  Custom fields
   ---------------------------------------------------------------------------

   --  HDR-CUSTOM-001: a safe custom field is added and read back; a reserved
   --  name is rejected.
   procedure Test_Custom_Field (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Set_Result :=
        Add_Custom_Field (Empty_Set, "X-Mailer", "smtplib 1.0");
   begin
      Assert (Is_Success (R), "custom field added");
      Assert (Custom_Field_Count (Value (R)) = 1, "one custom field");
      Assert (Custom_Field_Name (Value (R), 1) = "X-Mailer", "name back");
      Assert (Custom_Field_Value (Value (R), 1) = "smtplib 1.0", "value back");
      Assert
        (not Is_Success (Add_Custom_Field (Empty_Set, "To", "x@y")),
         "reserved custom name rejected");
      Assert
        (not Is_Success (Add_Custom_Field (Empty_Set, "X-Bad", "a" & LF & "b")),
         "custom value with LF rejected");
   end Test_Custom_Field;

   ---------------------------------------------------------------------------
   --  Opaque (unsafe) field
   ---------------------------------------------------------------------------

   --  HDR-UNSAFE-001: a prevalidated opaque field is accepted and marks the set
   --  transformation-restricted, recording the unsafe choice.
   procedure Test_Opaque_Accept (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Set_Result :=
        Smtplib.Headers.Unsafe.Add_Opaque_Field
          (Empty_Set, "X-Legacy-Trace: node-7; hop=3");
   begin
      Assert (Is_Success (R), "opaque field accepted");
      Assert (Opaque_Field_Count (Value (R)) = 1, "one opaque field");
      Assert
        (Opaque_Field (Value (R), 1) = "X-Legacy-Trace: node-7; hop=3",
         "opaque field stored verbatim");
      Assert
        (Is_Transformation_Restricted (Value (R)),
         "set marked transformation-restricted");
      Assert
        (Unsafe_Choices (Value (R))
           (Smtplib.Unsafe.Opaque_Prevalidated_Header_Field),
         "opaque unsafe choice recorded");
   end Test_Opaque_Accept;

   --  HDR-UNSAFE-002: the opaque path still rejects a line break (a whole block
   --  / two fields / a continuation), an empty name, and an oversize field.
   procedure Test_Opaque_Reject (T : in out Fixture) is
      pragma Unreferenced (T);
      package U renames Smtplib.Headers.Unsafe;
      Big : constant String (1 .. 4_000) := [others => 'x'];
   begin
      Assert
        (Key (Error (U.Add_Opaque_Field
           (Empty_Set, "X-A: 1" & CR & LF & "X-B: 2")))
           = "smtplib.header.opaque-line-break",
         "two fields / CRLF injection rejected");
      Assert
        (not Is_Success
           (U.Add_Opaque_Field (Empty_Set, "X-A: 1" & LF & "X-B: 2")),
         "bare LF rejected");
      Assert
        (Key (Error (U.Add_Opaque_Field (Empty_Set, ": no name")))
           = "smtplib.header.opaque-invalid-name",
         "empty field name rejected");
      Assert
        (not Is_Success (U.Add_Opaque_Field (Empty_Set, "X-No-Colon value")),
         "field with no colon rejected");
      Assert
        (Key (Error (U.Add_Opaque_Field (Empty_Set, "X-Big: " & Big)))
           = "smtplib.header.opaque-too-long",
         "oversize opaque field rejected");
   end Test_Opaque_Reject;

   ---------------------------------------------------------------------------
   --  Limit enforcement
   ---------------------------------------------------------------------------

   --  HDR-LIMIT-001: the header-count and semantic-length limits are enforced.
   procedure Test_Limits (T : in out Fixture) is
      pragma Unreferenced (T);
      Tight : constant Header_Limits :=
        (Max_Name_Length => 100, Max_Semantic_Length => 5, Max_Header_Count => 1);
      S1    : constant Header_Set :=
        Value (Set_Mime_Version (Empty_Set (Tight), Mime_Version_1_0));
   begin
      --  Count limit: one field allowed, a second rejected.
      Assert (Field_Count (S1) = 1, "one field present");
      Assert
        (Key (Error (Set_Subject
           (S1, Value (Make_Semantic_Text ("ok", Tight)))))
           = "smtplib.header.too-many-headers",
         "over Max_Header_Count rejected");
      --  Semantic-length limit (5): a longer value is rejected.
      Assert
        (Key (Error (Make_Semantic_Text ("123456", Tight)))
           = "smtplib.header.value-too-long",
         "over Max_Semantic_Length rejected");
      Assert
        (Is_Success (Make_Semantic_Text ("12345", Tight)),
         "value at the limit accepted");
   end Test_Limits;

   --  HDR-TO-001: To carries an address list including a group; read back.
   procedure Test_To_List (T : in out Fixture) is
      pragma Unreferenced (T);
      G : A.Address_Group := A.Empty_Group ("Team");
      L : Address_List := Empty_Address_List;
      R : Set_Result;
   begin
      G := A.Add_Member (G, Hmbox ("dev@example.com"));
      L := Append (L, Haddr ("lead@example.com"));
      L := Append (L, A.From_Group (G));
      R := Set_To (Empty_Set, L);
      Assert (Is_Success (R), "To with mailbox + group accepted");
      Assert (Count (To (Value (R))) = 2, "two addresses");
      Assert (A.Is_Group (Element (To (Value (R)), 2)), "second is a group");
   end Test_To_List;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("HDR-NAME-001: valid name", Test_Name_Valid'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-NAME-002: invalid names", Test_Name_Invalid'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-NAME-003: reserved names",
         Test_Name_Reserved'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-VAL-001: value rejects line breaks",
         Test_Value_Rejects'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-VAL-002: UTF-8 subject", Test_Subject_Utf8'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-FROM-001: multiple mailboxes",
         Test_From_Multiple'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-DUP-001: singleton Date",
         Test_Singleton_Date'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-DATE-001: date validation", Test_Date'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-MSGID-001: message-id", Test_Message_Id'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-CUSTOM-001: custom field",
         Test_Custom_Field'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-UNSAFE-001: opaque accept",
         Test_Opaque_Accept'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-UNSAFE-002: opaque reject",
         Test_Opaque_Reject'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-LIMIT-001: limits", Test_Limits'Access));
      Suite.Add_Test
        (Caller.Create ("HDR-TO-001: address list with group",
         Test_To_List'Access));
   end Add_Tests;

end Header_Tests;
