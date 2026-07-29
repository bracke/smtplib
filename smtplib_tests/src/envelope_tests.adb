with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib.Addresses;
with Smtplib.Envelopes; use Smtplib.Envelopes;
with Smtplib.Errors;

package body Envelope_Tests is

   package A renames Smtplib.Addresses;

   function Mbox (S : String) return A.Envelope_Mailbox is
     (A.Value (A.Parse_Envelope_Mailbox (S)));

   function Fwd (S : String) return A.Forward_Path is
     (A.Forward_Path_Of (Mbox (S)));

   ---------------------------------------------------------------------------
   --  Reverse and forward paths
   ---------------------------------------------------------------------------

   --  ENV-NULL-001: the null reverse path is a distinct typed value.
   procedure Test_Null_Reverse (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (A.Is_Null (A.Null_Reverse_Path), "null reverse path is null");
      Assert (A.Serialize (A.Null_Reverse_Path) = "<>", "serializes as <>");
      Assert
        (not A.Is_Null (A.Reverse_Path_Of (Mbox ("a@b.com"))),
         "a mailbox reverse path is not null");
   end Test_Null_Reverse;

   --  ENV-NULL-002: "<>" parses to the null reverse path, distinct from any
   --  forward path.
   procedure Test_Parse_Null_Reverse (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant A.Reverse_Path_Result := A.Parse_Reverse_Path ("<>");
   begin
      Assert (A.Is_Success (R), "<> parses");
      Assert (A.Is_Null (A.Value (R)), "and is the null reverse path");
   end Test_Parse_Null_Reverse;

   --  ENV-FWD-001: a forward path always carries a mailbox and serializes with
   --  brackets.
   procedure Test_Forward_Path (T : in out Fixture) is
      pragma Unreferenced (T);
      F : constant A.Forward_Path := Fwd ("user@example.com");
   begin
      Assert (A.Serialize (F) = "<user@example.com>", "serializes with brackets");
      Assert
        (A.Serialize (A.Mailbox (F)) = "user@example.com",
         "mailbox accessible");
   end Test_Forward_Path;

   --  ENV-FWD-002: a forward path can never be null; "<>" is rejected.
   procedure Test_Forward_Not_Null (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant A.Forward_Path_Result := A.Parse_Forward_Path ("<>");
   begin
      Assert (not A.Is_Success (R), "<> rejected as a forward path");
      Assert
        (Smtplib.Errors.Message_Key (A.Error (R))
           = "smtplib.address.null-forward-path",
         "null-forward-path key");
   end Test_Forward_Not_Null;

   ---------------------------------------------------------------------------
   --  Recipient identity, order, duplicates
   ---------------------------------------------------------------------------

   function Three_Recipients return Envelope is
      E : Envelope :=
        Create_Envelope (A.Reverse_Path_Of (Mbox ("sender@example.com")));
   begin
      E := Value (Add_Recipient (E, Fwd ("a@example.com")));
      E := Value (Add_Recipient (E, Fwd ("b@example.com")));
      E := Value (Add_Recipient (E, Fwd ("c@example.com")));
      return E;
   end Three_Recipients;

   --  ENV-ID-001: recipients get stable 1-based identifiers in insertion order.
   procedure Test_Recipient_Ids (T : in out Fixture) is
      pragma Unreferenced (T);
      E : constant Envelope := Three_Recipients;
   begin
      Assert (Recipient_Count (E) = 3, "three recipients");
      Assert (Id_Number (Id (Recipient (E, 1))) = 1, "first id is 1");
      Assert (Id_Number (Id (Recipient (E, 2))) = 2, "second id is 2");
      Assert (Id_Number (Id (Recipient (E, 3))) = 3, "third id is 3");
   end Test_Recipient_Ids;

   --  ENV-ID-002: rebuilding the same recipients in the same order reproduces
   --  the same identifiers.
   procedure Test_Recipient_Id_Stable (T : in out Fixture) is
      pragma Unreferenced (T);
      E1 : constant Envelope := Three_Recipients;
      E2 : constant Envelope := Three_Recipients;
   begin
      for I in 1 .. 3 loop
         Assert
           (Id (Recipient (E1, I)) = Id (Recipient (E2, I)),
            "identifiers stable across a rebuild");
      end loop;
   end Test_Recipient_Id_Stable;

   --  ENV-DUP-001: duplicate recipients are preserved, never deduplicated.
   procedure Test_Duplicates (T : in out Fixture) is
      pragma Unreferenced (T);
      E : Envelope :=
        Create_Envelope (A.Reverse_Path_Of (Mbox ("s@example.com")));
   begin
      E := Value (Add_Recipient (E, Fwd ("dup@example.com")));
      E := Value (Add_Recipient (E, Fwd ("other@example.com")));
      E := Value (Add_Recipient (E, Fwd ("dup@example.com")));
      Assert (Recipient_Count (E) = 3, "no deduplication");
      Assert
        (A.Serialize (A.Mailbox (Path (Recipient (E, 1))))
           = "dup@example.com",
         "first is the duplicate");
      Assert
        (A.Serialize (A.Mailbox (Path (Recipient (E, 3))))
           = "dup@example.com",
         "third is the duplicate again");
      Assert
        (Id_Number (Id (Recipient (E, 1)))
           /= Id_Number (Id (Recipient (E, 3))),
         "duplicates still have distinct ids");
   end Test_Duplicates;

   --  ENV-DUP-002: insertion order is preserved.
   procedure Test_Order (T : in out Fixture) is
      pragma Unreferenced (T);
      E : constant Envelope := Three_Recipients;
   begin
      Assert
        (A.Serialize (A.Mailbox (Path (Recipient (E, 1)))) = "a@example.com",
         "position 1");
      Assert
        (A.Serialize (A.Mailbox (Path (Recipient (E, 2)))) = "b@example.com",
         "position 2");
      Assert
        (A.Serialize (A.Mailbox (Path (Recipient (E, 3)))) = "c@example.com",
         "position 3");
   end Test_Order;

   ---------------------------------------------------------------------------
   --  DSN
   ---------------------------------------------------------------------------

   --  DSN-NOTIFY-001: a NOTIFY subset serializes in the fixed canonical order.
   procedure Test_Notify_Subset (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Notification_Result :=
        Make_Notification
          ([Notify_Success => True, Notify_Delay => True, others => False]);
   begin
      Assert (Is_Success (R), "subset builds");
      Assert (Notifies_On (Value (R), Notify_Success), "success on");
      Assert (not Notifies_On (Value (R), Notify_Failure), "failure off");
      Assert
        (To_Parameter (Value (R)) = "SUCCESS,DELAY",
         "canonical order SUCCESS,DELAY");
   end Test_Notify_Subset;

   --  DSN-NOTIFY-002: NEVER is mutually exclusive with all other conditions.
   procedure Test_Notify_Never (T : in out Fixture) is
      pragma Unreferenced (T);
      Bad  : constant Notification_Result :=
        Make_Notification
          ([Notify_Never => True, Notify_Success => True, others => False]);
      Only : constant Notification_Result :=
        Make_Notification ([Notify_Never => True, others => False]);
   begin
      Assert (not Is_Success (Bad), "NEVER + SUCCESS rejected");
      Assert
        (Smtplib.Errors.Message_Key (Error (Bad))
           = "smtplib.dsn.notify-never-exclusive",
         "exclusivity key");
      Assert (Is_Success (Only), "NEVER alone accepted");
      Assert (Is_Never (Value (Only)), "and is NEVER");
      Assert (To_Parameter (Value (Only)) = "NEVER", "serializes as NEVER");
   end Test_Notify_Never;

   --  DSN-NOTIFY-003: an empty selection is the unspecified set.
   procedure Test_Notify_Unspecified (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Notification_Result :=
        Make_Notification ([others => False]);
   begin
      Assert (Is_Success (R), "empty selection builds");
      Assert (Is_Unspecified (Value (R)), "is unspecified");
      Assert (To_Parameter (Value (R)) = "", "emits no parameter");
   end Test_Notify_Unspecified;

   --  DSN-RET-001: the return-content option round-trips on envelope options.
   procedure Test_Return_Content (T : in out Fixture) is
      pragma Unreferenced (T);
      Opts : constant Envelope_Options :=
        (Return_Content => Return_Headers, Envid => No_Envelope_Id);
      E    : constant Envelope :=
        Create_Envelope (A.Null_Reverse_Path, Opts);
   begin
      Assert
        (Options (E).Return_Content = Return_Headers,
         "RET=HDRS stored on the envelope");
   end Test_Return_Content;

   --  DSN-ENVID-001: ENVID validates and xtext-encodes; non-printable rejected.
   procedure Test_Envid (T : in out Fixture) is
      pragma Unreferenced (T);
      Good : constant Envelope_Id_Result := Make_Envelope_Id ("a b");
      Bad  : constant Envelope_Id_Result :=
        Make_Envelope_Id ("x" & Character'Val (9) & "y");
   begin
      Assert (Is_Success (Good), "printable envid accepted");
      Assert (Raw_Value (Value (Good)) = "a b", "raw preserved");
      Assert (To_Xtext (Value (Good)) = "a+20b", "space xtext-encoded");
      Assert (not Is_Success (Bad), "tab rejected");
   end Test_Envid;

   --  DSN-ORCPT-001: ORCPT xtext-encodes "addr-type;address".
   procedure Test_Orcpt (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Original_Recipient_Result :=
        Make_Original_Recipient ("user@example.com");
   begin
      Assert (Is_Success (R), "orcpt builds");
      Assert (Addr_Type (Value (R)) = "rfc822", "default addr-type");
      Assert
        (To_Xtext (Value (R)) = "rfc822;user@example.com",
         "printable orcpt passes through xtext");
   end Test_Orcpt;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("ENV-NULL-001: null reverse path",
         Test_Null_Reverse'Access));
      Suite.Add_Test
        (Caller.Create ("ENV-NULL-002: parse <>",
         Test_Parse_Null_Reverse'Access));
      Suite.Add_Test
        (Caller.Create ("ENV-FWD-001: forward path", Test_Forward_Path'Access));
      Suite.Add_Test
        (Caller.Create ("ENV-FWD-002: forward never null",
         Test_Forward_Not_Null'Access));
      Suite.Add_Test
        (Caller.Create ("ENV-ID-001: recipient ids", Test_Recipient_Ids'Access));
      Suite.Add_Test
        (Caller.Create ("ENV-ID-002: id stability",
         Test_Recipient_Id_Stable'Access));
      Suite.Add_Test
        (Caller.Create ("ENV-DUP-001: duplicates", Test_Duplicates'Access));
      Suite.Add_Test
        (Caller.Create ("ENV-DUP-002: order", Test_Order'Access));
      Suite.Add_Test
        (Caller.Create ("DSN-NOTIFY-001: subset", Test_Notify_Subset'Access));
      Suite.Add_Test
        (Caller.Create ("DSN-NOTIFY-002: never exclusive",
         Test_Notify_Never'Access));
      Suite.Add_Test
        (Caller.Create ("DSN-NOTIFY-003: unspecified",
         Test_Notify_Unspecified'Access));
      Suite.Add_Test
        (Caller.Create ("DSN-RET-001: return content",
         Test_Return_Content'Access));
      Suite.Add_Test
        (Caller.Create ("DSN-ENVID-001: envid", Test_Envid'Access));
      Suite.Add_Test
        (Caller.Create ("DSN-ORCPT-001: orcpt", Test_Orcpt'Access));
   end Add_Tests;

end Envelope_Tests;
