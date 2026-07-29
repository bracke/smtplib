with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Addresses;
with Smtplib.Envelopes;
with Smtplib.Errors;
with Smtplib.Headers;
with Smtplib.Message_Sources.Memory;
with Smtplib.Messages;
with Smtplib.Mime;

with Protocol_Support;

package body Message_Tests is

   use Smtplib;
   package A renames Smtplib.Addresses;
   package H renames Smtplib.Headers;
   package V renames Smtplib.Envelopes;
   package M renames Smtplib.Messages;
   package MIME renames Smtplib.Mime;
   package Mem renames Smtplib.Message_Sources.Memory;
   package PS renames Protocol_Support;

   use type H.Month_Name;

   ---------------------------------------------------------------------------
   --  Deterministic injected providers (fixed clock, counting id, sequential
   --  boundaries) so every finalization is exactly reproducible.
   ---------------------------------------------------------------------------

   function Img (N : Natural) return String is
      S : constant String := Natural'Image (N);
   begin
      return S (S'First + 1 .. S'Last);
   end Img;

   type Fixed_Clock is new M.Clock_Provider with record
      D : H.Header_Date;
   end record;
   overriding procedure Read_Now
     (Provider : in out Fixed_Clock; Value : out H.Header_Date);

   overriding procedure Read_Now
     (Provider : in out Fixed_Clock; Value : out H.Header_Date) is
   begin
      Value := Provider.D;
   end Read_Now;

   type Counting_Ids is new M.Message_Id_Provider with record
      N : Natural := 0;
   end record;
   overriding procedure Next_Message_Id
     (Provider : in out Counting_Ids; Value : out H.Message_Id);

   overriding procedure Next_Message_Id
     (Provider : in out Counting_Ids; Value : out H.Message_Id) is
   begin
      Provider.N := Provider.N + 1;
      Value :=
        H.Value (H.Make_Message_Id ("msg-" & Img (Provider.N), "test.example"));
   end Next_Message_Id;

   type Seq_Boundaries is new M.Boundary_Provider with record
      N : Natural := 0;
   end record;
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter);

   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter) is
   begin
      Value := M.Make_Boundary ("b" & Img (Provider.N));
      Provider.N := Provider.N + 1;
   end Next_Boundary;

   --  A fixed clock date distinct from anything a test sets explicitly.
   Clock_Date : constant H.Header_Date :=
     H.Value (H.Make_Date (2020, H.January, 1, 0, 0, 0));

   ---------------------------------------------------------------------------
   --  Small value helpers
   ---------------------------------------------------------------------------

   function Hmbox (S : String) return A.Header_Mailbox is
     (A.Value (A.Parse_Header_Mailbox (S)));

   function Haddr (S : String) return A.Header_Address is
     (A.From_Mailbox (Hmbox (S)));

   function From1 (S : String) return H.Mailbox_List is
     (H.Append (H.Empty_Mailbox_List, Hmbox (S)));

   function Key (Outcome : M.Build_Outcome) return String is
     (Smtplib.Errors.Message_Key (M.Error (Outcome)));

   --  Content shared by every message body. Aliased and constant so a source
   --  can reference it and it outlives every message built from it.
   Body_Bytes : aliased constant Octet_Array := PS.Bytes ("hello body");
   Html_Bytes : aliased constant Octet_Array := PS.Bytes ("<p>hi</p>");
   Att_Bytes  : aliased constant Octet_Array := PS.Bytes ("ATTACH");

   function Ok_Tree (R : MIME.Build_Result) return MIME.Mime_Tree is
   begin
      Assert (MIME.Is_Success (R), "tree build");
      return MIME.Value (R);
   end Ok_Tree;

   ---------------------------------------------------------------------------
   --  MSG-BUILD-001: builder happy path finalizes into an immutable message.
   ---------------------------------------------------------------------------

   procedure Test_Happy_Path (T : in out Fixture) is
      pragma Unreferenced (T);
      Src   : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit,
                                     Src'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock := (D => Clock_Date);
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      M.Set_From (B, From1 ("alice@example.com"));
      M.Add_To (B, Haddr ("bob@example.com"), O);
      Assert (M.Is_Success (O), "add to");
      M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Greetings")));
      M.Set_Date (B, H.Value (H.Make_Date (2026, H.July, 19, 10, 0)));
      M.Set_Message_Id (B, H.Value (H.Make_Message_Id ("fixed", "example.com")));
      M.Set_Mime_Root (B, Root);

      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "finalize succeeds");
      Assert (M.Is_Finalized (Msg), "message is finalized");

      declare
         F : constant H.Header_Set := M.Fields (Msg);
      begin
         Assert (H.Has_From (F) and then H.Has_To (F), "from and to present");
         Assert (H.Has_Subject (F) and then H.Has_Date (F), "subject and date");
         Assert (H.Has_Message_Id (F), "message-id present");
         Assert (H.Has_Mime_Version (F), "mime-version defaulted in");
      end;
      --  The caller's explicit id was kept (no provider consulted).
      Assert (H.Id_Left (M.Finalized_Message_Id (Msg)) = "fixed",
              "explicit message-id kept");
      Assert (Ids.N = 0, "id provider not consulted when id was set");
      Assert (M.Boundary_Count (Msg) = 0, "a single leaf has no boundaries");
   end Test_Happy_Path;

   ---------------------------------------------------------------------------
   --  MSG-FROM-001: a message with no From is rejected.
   ---------------------------------------------------------------------------

   procedure Test_Missing_From (T : in out Fixture) is
      pragma Unreferenced (T);
      Src   : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit,
                                     Src'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock := (D => Clock_Date);
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      M.Set_Mime_Root (B, Root);
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (not M.Is_Success (O), "missing From rejected");
      Assert (Key (O) = "smtplib.message.missing-from", "missing-from key");
      Assert (not M.Is_Finalized (Msg), "message not finalized on failure");
   end Test_Missing_From;

   ---------------------------------------------------------------------------
   --  MSG-SENDER-001: multiple From mailboxes require a Sender.
   ---------------------------------------------------------------------------

   procedure Test_Multi_From_Needs_Sender (T : in out Fixture) is
      pragma Unreferenced (T);
      Src   : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit,
                                     Src'Unchecked_Access));
      Two   : constant H.Mailbox_List :=
        H.Append (From1 ("alice@example.com"), Hmbox ("carol@example.com"));
      Clock : Fixed_Clock := (D => Clock_Date);
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      declare
         B : M.Message_Builder := M.New_Builder;
      begin
         M.Set_From (B, Two);
         M.Set_Mime_Root (B, Root);
         M.Finalize (B, Clock, Ids, Bnd, Msg, O);
         Assert (not M.Is_Success (O), "multiple From without Sender rejected");
         Assert (Key (O) = "smtplib.message.sender-required", "sender key");
      end;
      --  With a Sender the same message finalizes.
      declare
         B : M.Message_Builder := M.New_Builder;
      begin
         M.Set_From (B, Two);
         M.Set_Sender (B, Hmbox ("alice@example.com"));
         M.Set_Mime_Root (B, Root);
         M.Finalize (B, Clock, Ids, Bnd, Msg, O);
         Assert (M.Is_Success (O), "multiple From with Sender accepted");
      end;
   end Test_Multi_From_Needs_Sender;

   ---------------------------------------------------------------------------
   --  MSG-AUTOGEN-001: injected providers supply a missing Date and Message-ID.
   ---------------------------------------------------------------------------

   procedure Test_Autogen (T : in out Fixture) is
      pragma Unreferenced (T);
      Src   : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit,
                                     Src'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock := (D => Clock_Date);
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      M.Set_From (B, From1 ("alice@example.com"));
      M.Set_Mime_Root (B, Root);
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "finalize with auto date/id");
      Assert (H.Year (M.Finalized_Date (Msg)) = 2020
              and then H.Month (M.Finalized_Date (Msg)) = H.January,
              "date came from the clock provider");
      Assert (H.Id_Left (M.Finalized_Message_Id (Msg)) = "msg-1"
              and then H.Id_Right (M.Finalized_Message_Id (Msg)) = "test.example",
              "message-id came from the id provider");
   end Test_Autogen;

   ---------------------------------------------------------------------------
   --  MSG-REQUIRE-001: a policy that forbids generation rejects a missing Date
   --  or Message-ID.
   ---------------------------------------------------------------------------

   procedure Test_Require_Policy (T : in out Fixture) is
      pragma Unreferenced (T);
      Src   : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit,
                                     Src'Unchecked_Access));
      Clock : Fixed_Clock := (D => Clock_Date);
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
      No_Date_Policy : constant M.Finalize_Policy :=
        (Bcc => M.Omit_Bcc_Header, Generate_Date => False,
         Generate_Message_Id => True);
      No_Id_Policy   : constant M.Finalize_Policy :=
        (Bcc => M.Omit_Bcc_Header, Generate_Date => True,
         Generate_Message_Id => False);
   begin
      declare
         B : M.Message_Builder := M.New_Builder;
      begin
         M.Set_From (B, From1 ("alice@example.com"));
         M.Set_Mime_Root (B, Root);
         M.Finalize (B, Clock, Ids, Bnd, Msg, O, No_Date_Policy);
         Assert (not M.Is_Success (O)
                 and then Key (O) = "smtplib.message.missing-date",
                 "missing date rejected under no-generate policy");
      end;
      declare
         B : M.Message_Builder := M.New_Builder;
      begin
         M.Set_From (B, From1 ("alice@example.com"));
         M.Set_Mime_Root (B, Root);
         M.Finalize (B, Clock, Ids, Bnd, Msg, O, No_Id_Policy);
         Assert (not M.Is_Success (O)
                 and then Key (O) = "smtplib.message.missing-message-id",
                 "missing message-id rejected under no-generate policy");
      end;
   end Test_Require_Policy;

   ---------------------------------------------------------------------------
   --  MSG-MISSING-ROOT-001: a message with no root MIME content is rejected.
   ---------------------------------------------------------------------------

   procedure Test_Missing_Root (T : in out Fixture) is
      pragma Unreferenced (T);
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock := (D => Clock_Date);
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      M.Set_From (B, From1 ("alice@example.com"));
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (not M.Is_Success (O)
              and then Key (O) = "smtplib.message.missing-root",
              "missing root rejected");
   end Test_Missing_Root;

   --  Build a nested multipart/mixed [ alternative[plain,html], attachment ]
   --  root -- two multipart entities, hence two frozen boundaries.
   function Nested_Root
     (Plain, Html, Att : not null MIME.Content_Reference) return MIME.Mime_Tree
   is
      Alt : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Multipart
                   (MIME.Multipart_Alternative,
                    [Ok_Tree (MIME.Make_Discrete
                                (MIME.Text_Plain, MIME.CTE_7bit, Plain)),
                     Ok_Tree (MIME.Make_Discrete
                                (MIME.Text_Html, MIME.CTE_7bit, Html))]));
      Attach : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Application_Octet_Stream, MIME.CTE_Base64, Att));
   begin
      return Ok_Tree (MIME.Make_Multipart (MIME.Multipart_Mixed, [Alt, Attach]));
   end Nested_Root;

   ---------------------------------------------------------------------------
   --  MSG-RETRY-001 (MIME-003): Date, Message-ID and boundaries are frozen at
   --  finalization and byte-stable across re-reads -- never regenerated.
   ---------------------------------------------------------------------------

   procedure Test_Retry_Stability (T : in out Fixture) is
      pragma Unreferenced (T);
      PSrc  : aliased Mem.Memory_Source (Body_Bytes'Access);
      HSrc  : aliased Mem.Memory_Source (Html_Bytes'Access);
      ASrc  : aliased Mem.Memory_Source (Att_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Nested_Root (PSrc'Unchecked_Access, HSrc'Unchecked_Access,
                     ASrc'Unchecked_Access);
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock := (D => Clock_Date);
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      M.Set_From (B, From1 ("alice@example.com"));
      M.Set_Mime_Root (B, Root);
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "nested multipart finalizes");
      Assert (M.Boundary_Count (Msg) = 2, "two multipart entities => two boundaries");

      --  The boundaries came from the sequential provider, once each.
      Assert (M.Boundary (Msg, 1) = "b0" and then M.Boundary (Msg, 2) = "b1",
              "boundaries assigned deterministically in node order");

      --  Re-reading the frozen values yields identical results (a retry would
      --  serialize identical Date / Message-ID / boundaries).
      declare
         D1 : constant H.Header_Date := M.Finalized_Date (Msg);
         D2 : constant H.Header_Date := M.Finalized_Date (Msg);
         Id1 : constant String := H.Id_Left (M.Finalized_Message_Id (Msg));
         Id2 : constant String := H.Id_Left (M.Finalized_Message_Id (Msg));
      begin
         Assert (H.Year (D1) = H.Year (D2) and then H.Month (D1) = H.Month (D2),
                 "date is stable across re-reads");
         Assert (Id1 = Id2, "message-id is stable across re-reads");
         Assert (M.Boundary (Msg, 1) = "b0" and then M.Boundary (Msg, 2) = "b1",
                 "boundaries are stable across re-reads (never regenerated)");
      end;
      --  The provider advanced exactly twice: no boundary was regenerated.
      Assert (Bnd.N = 2, "boundary provider consulted exactly once per multipart");
   end Test_Retry_Stability;

   ---------------------------------------------------------------------------
   --  BCC-001: the Bcc header is omitted by default but the recipient is kept
   --  for envelope derivation; an explicit policy includes the header.
   ---------------------------------------------------------------------------

   procedure Test_Bcc_Policy (T : in out Fixture) is
      pragma Unreferenced (T);
      Src   : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit,
                                     Src'Unchecked_Access));
      Clock : Fixed_Clock := (D => Clock_Date);
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
      Include : constant M.Finalize_Policy :=
        (Bcc => M.Include_Bcc_Header, Generate_Date => True,
         Generate_Message_Id => True);
   begin
      --  Default policy: header omitted, recipient still derivable.
      declare
         B : M.Message_Builder := M.New_Builder;
      begin
         M.Set_From (B, From1 ("alice@example.com"));
         M.Add_Bcc (B, Haddr ("secret@example.com"), O);
         Assert (M.Is_Success (O), "add bcc");
         M.Add_To (B, Haddr ("bob@example.com"), O);
         Assert (M.Is_Success (O), "add to");
         M.Set_Mime_Root (B, Root);
         M.Finalize (B, Clock, Ids, Bnd, Msg, O);
         Assert (M.Is_Success (O), "finalize with default bcc policy");
         Assert (not M.Bcc_Header_Present (Msg), "bcc header omitted by default");
         Assert (not H.Has_Bcc (M.Fields (Msg)), "no bcc field in header set");
         declare
            E : constant M.Envelope_Outcome := M.Derive_Envelope (Msg);
         begin
            Assert (M.Is_Success (E), "derive envelope");
            Assert (V.Recipient_Count (M.Value (E)) = 2,
                    "envelope includes the semantic bcc recipient");
         end;
      end;
      --  Include policy: header present.
      declare
         B : M.Message_Builder := M.New_Builder;
      begin
         M.Set_From (B, From1 ("alice@example.com"));
         M.Add_Bcc (B, Haddr ("secret@example.com"), O);
         Assert (M.Is_Success (O), "add bcc 2");
         M.Set_Mime_Root (B, Root);
         M.Finalize (B, Clock, Ids, Bnd, Msg, O, Include);
         Assert (M.Is_Success (O), "finalize with include bcc policy");
         Assert (M.Bcc_Header_Present (Msg), "bcc header present under policy");
         Assert (H.Has_Bcc (M.Fields (Msg)), "bcc field in header set");
      end;
   end Test_Bcc_Policy;

   --  Finalize a standard single-recipient-less message for derivation tests.
   --  From is the only address; recipients are added by the caller beforehand.
   procedure Finalize_For_Derive
     (B   : in out M.Message_Builder;
      Src : not null MIME.Content_Reference;
      Msg : out M.Finalized_Message;
      O   : out M.Build_Outcome)
   is
      Clock : Fixed_Clock := (D => Clock_Date);
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit, Src));
   begin
      M.Set_Mime_Root (B, Root);
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
   end Finalize_For_Derive;

   ---------------------------------------------------------------------------
   --  DERIVE-REVERSE-001: reverse path is Sender-else-first-From.
   ---------------------------------------------------------------------------

   procedure Test_Derive_Reverse (T : in out Fixture) is
      pragma Unreferenced (T);
      Src : aliased Mem.Memory_Source (Body_Bytes'Access);
      Msg : M.Finalized_Message;
      O   : M.Build_Outcome;
   begin
      --  No Sender: reverse path is the first From mailbox.
      declare
         B : M.Message_Builder := M.New_Builder;
      begin
         M.Set_From (B, H.Append (From1 ("first@example.com"),
                                  Hmbox ("second@example.com")));
         M.Set_Sender (B, Hmbox ("first@example.com"));  -- required for 2 From
         M.Add_To (B, Haddr ("bob@example.com"), O);
         Finalize_For_Derive (B, Src'Unchecked_Access, Msg, O);
         Assert (M.Is_Success (O), "finalize");
         declare
            E : constant M.Envelope_Outcome := M.Derive_Envelope (Msg);
         begin
            Assert (M.Is_Success (E), "derive");
            Assert (A.Serialize (V.Reverse_Path (M.Value (E)))
                      = "<first@example.com>",
                    "reverse path is the Sender mailbox");
         end;
      end;
      --  Single From, no Sender: reverse path is that From mailbox.
      declare
         B : M.Message_Builder := M.New_Builder;
      begin
         M.Set_From (B, From1 ("solo@example.com"));
         M.Add_To (B, Haddr ("bob@example.com"), O);
         Finalize_For_Derive (B, Src'Unchecked_Access, Msg, O);
         Assert (M.Is_Success (O), "finalize solo");
         declare
            E : constant M.Envelope_Outcome := M.Derive_Envelope (Msg);
         begin
            Assert (A.Serialize (V.Reverse_Path (M.Value (E)))
                      = "<solo@example.com>",
                    "reverse path is the first From mailbox");
         end;
      end;
   end Test_Derive_Reverse;

   ---------------------------------------------------------------------------
   --  DERIVE-EMPTY-001: an empty recipient set is rejected.
   ---------------------------------------------------------------------------

   procedure Test_Derive_Empty (T : in out Fixture) is
      pragma Unreferenced (T);
      Src : aliased Mem.Memory_Source (Body_Bytes'Access);
      B   : M.Message_Builder := M.New_Builder;
      Msg : M.Finalized_Message;
      O   : M.Build_Outcome;
   begin
      M.Set_From (B, From1 ("alice@example.com"));
      Finalize_For_Derive (B, Src'Unchecked_Access, Msg, O);
      Assert (M.Is_Success (O), "finalize (no recipients)");
      declare
         E : constant M.Envelope_Outcome := M.Derive_Envelope (Msg);
      begin
         Assert (not M.Is_Success (E), "empty recipient derivation rejected");
         Assert (Smtplib.Errors.Message_Key (M.Error (E))
                   = "smtplib.message.no-recipients", "no-recipients key");
      end;
   end Test_Derive_Empty;

   ---------------------------------------------------------------------------
   --  DERIVE-ORDER-001: To + Cc + Bcc union preserves order and duplicates.
   ---------------------------------------------------------------------------

   procedure Test_Derive_Order_Dups (T : in out Fixture) is
      pragma Unreferenced (T);
      Src : aliased Mem.Memory_Source (Body_Bytes'Access);
      B   : M.Message_Builder := M.New_Builder;
      Msg : M.Finalized_Message;
      O   : M.Build_Outcome;

      function Path_At (E : V.Envelope; I : Positive) return String is
        (A.Serialize (V.Path (V.Recipient (E, I))));
   begin
      M.Set_From (B, From1 ("alice@example.com"));
      M.Add_To (B, Haddr ("a@example.com"), O);
      M.Add_To (B, Haddr ("a@example.com"), O);   --  a duplicate, kept
      M.Add_Cc (B, Haddr ("c@example.com"), O);
      M.Add_Bcc (B, Haddr ("d@example.com"), O);
      Finalize_For_Derive (B, Src'Unchecked_Access, Msg, O);
      Assert (M.Is_Success (O), "finalize");
      declare
         E : constant M.Envelope_Outcome := M.Derive_Envelope (Msg);
         Env : constant V.Envelope := M.Value (E);
      begin
         Assert (M.Is_Success (E), "derive");
         Assert (V.Recipient_Count (Env) = 4, "duplicates preserved (4 rcpts)");
         Assert (Path_At (Env, 1) = "<a@example.com>"
                 and then Path_At (Env, 2) = "<a@example.com>"
                 and then Path_At (Env, 3) = "<c@example.com>"
                 and then Path_At (Env, 4) = "<d@example.com>",
                 "order is To, To(dup), Cc, Bcc");
      end;
   end Test_Derive_Order_Dups;

   ---------------------------------------------------------------------------
   --  DERIVE-STABLE-001: deriving twice yields identical envelopes with the
   --  same stable recipient identifiers.
   ---------------------------------------------------------------------------

   procedure Test_Derive_Stable (T : in out Fixture) is
      pragma Unreferenced (T);
      Src : aliased Mem.Memory_Source (Body_Bytes'Access);
      B   : M.Message_Builder := M.New_Builder;
      Msg : M.Finalized_Message;
      O   : M.Build_Outcome;
   begin
      M.Set_From (B, From1 ("alice@example.com"));
      M.Add_To (B, Haddr ("a@example.com"), O);
      M.Add_Cc (B, Haddr ("c@example.com"), O);
      Finalize_For_Derive (B, Src'Unchecked_Access, Msg, O);
      Assert (M.Is_Success (O), "finalize");
      declare
         E1 : constant M.Envelope_Outcome := M.Derive_Envelope (Msg);
         E2 : constant M.Envelope_Outcome := M.Derive_Envelope (Msg);
         V1 : constant V.Envelope := M.Value (E1);
         V2 : constant V.Envelope := M.Value (E2);
      begin
         Assert (V.Recipient_Count (V1) = V.Recipient_Count (V2),
                 "same recipient count both derivations");
         for I in 1 .. V.Recipient_Count (V1) loop
            Assert (A.Serialize (V.Path (V.Recipient (V1, I)))
                      = A.Serialize (V.Path (V.Recipient (V2, I))),
                    "same forward path per recipient");
            Assert (V.Id_Number (V.Id (V.Recipient (V1, I)))
                      = V.Id_Number (V.Id (V.Recipient (V2, I))),
                    "same stable recipient id per recipient");
         end loop;
      end;
   end Test_Derive_Stable;

   ---------------------------------------------------------------------------
   --  DERIVE-GROUP-001: a group address contributes each member as a recipient.
   ---------------------------------------------------------------------------

   procedure Test_Derive_Group (T : in out Fixture) is
      pragma Unreferenced (T);
      Src : aliased Mem.Memory_Source (Body_Bytes'Access);
      B   : M.Message_Builder := M.New_Builder;
      Msg : M.Finalized_Message;
      O   : M.Build_Outcome;
      Grp : A.Address_Group := A.Empty_Group ("Team");
   begin
      Grp := A.Add_Member (Grp, Hmbox ("x@example.com"));
      Grp := A.Add_Member (Grp, Hmbox ("y@example.com"));
      M.Set_From (B, From1 ("alice@example.com"));
      M.Add_To (B, A.From_Group (Grp), O);
      Assert (M.Is_Success (O), "add group");
      Finalize_For_Derive (B, Src'Unchecked_Access, Msg, O);
      Assert (M.Is_Success (O), "finalize");
      declare
         E : constant M.Envelope_Outcome := M.Derive_Envelope (Msg);
      begin
         Assert (M.Is_Success (E) and then V.Recipient_Count (M.Value (E)) = 2,
                 "group expands to its two members");
      end;
   end Test_Derive_Group;

   ---------------------------------------------------------------------------
   --  MSG-CUSTOM-001: a safe custom field survives finalization; a reserved
   --  name is rejected at the builder.
   ---------------------------------------------------------------------------

   procedure Test_Custom_Field (T : in out Fixture) is
      pragma Unreferenced (T);
      Src   : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit,
                                     Src'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock := (D => Clock_Date);
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      M.Add_Custom_Field (B, "From", "spoof@evil.com", O);
      Assert (not M.Is_Success (O), "reserved standard name rejected");

      M.Add_Custom_Field (B, "X-Mailer", "smtplib", O);
      Assert (M.Is_Success (O), "safe custom field accepted");

      M.Set_From (B, From1 ("alice@example.com"));
      M.Set_Mime_Root (B, Root);
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "finalize with custom field");
      Assert (H.Custom_Field_Count (M.Fields (Msg)) = 1, "one custom field kept");
      Assert (H.Custom_Field_Name (M.Fields (Msg), 1) = "X-Mailer",
              "custom field name preserved");
   end Test_Custom_Field;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test (Caller.Create
        ("MSG-BUILD-001: builder happy path finalizes", Test_Happy_Path'Access));
      Suite.Add_Test (Caller.Create
        ("MSG-FROM-001: missing From is rejected", Test_Missing_From'Access));
      Suite.Add_Test (Caller.Create
        ("MSG-SENDER-001: multiple From requires Sender",
         Test_Multi_From_Needs_Sender'Access));
      Suite.Add_Test (Caller.Create
        ("MSG-AUTOGEN-001: providers supply missing Date and Message-ID",
         Test_Autogen'Access));
      Suite.Add_Test (Caller.Create
        ("MSG-REQUIRE-001: no-generate policy rejects missing Date/Message-ID",
         Test_Require_Policy'Access));
      Suite.Add_Test (Caller.Create
        ("MSG-MISSING-ROOT-001: missing MIME root is rejected",
         Test_Missing_Root'Access));
      Suite.Add_Test (Caller.Create
        ("MSG-RETRY-001 (MIME-003): Date/Message-ID/boundaries frozen and stable",
         Test_Retry_Stability'Access));
      Suite.Add_Test (Caller.Create
        ("BCC-001: Bcc header omitted by default, recipient kept for envelope",
         Test_Bcc_Policy'Access));
      Suite.Add_Test (Caller.Create
        ("DERIVE-REVERSE-001: reverse path is Sender-else-first-From",
         Test_Derive_Reverse'Access));
      Suite.Add_Test (Caller.Create
        ("DERIVE-EMPTY-001: empty recipient set rejected",
         Test_Derive_Empty'Access));
      Suite.Add_Test (Caller.Create
        ("DERIVE-ORDER-001: To+Cc+Bcc union preserves order and duplicates",
         Test_Derive_Order_Dups'Access));
      Suite.Add_Test (Caller.Create
        ("DERIVE-STABLE-001: deriving twice yields identical stable envelopes",
         Test_Derive_Stable'Access));
      Suite.Add_Test (Caller.Create
        ("DERIVE-GROUP-001: a group contributes each member as a recipient",
         Test_Derive_Group'Access));
      Suite.Add_Test (Caller.Create
        ("MSG-CUSTOM-001: safe custom field kept, reserved name rejected",
         Test_Custom_Field'Access));
   end Add_Tests;

end Message_Tests;
