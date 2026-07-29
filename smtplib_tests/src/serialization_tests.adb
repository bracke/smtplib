with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Ada.Directories;

with Smtplib;
with Smtplib.Addresses;
with Smtplib.Errors;
with Smtplib.Headers;
with Smtplib.Message_Sources;
with Smtplib.Message_Sources.Memory;
with Smtplib.Messages;
with Smtplib.Mime;
with Smtplib.Network.Clocks;
with Smtplib.Results;
with Smtplib.Serialization;
with Smtplib.Serialization.Sinks;
with Smtplib.Serialization.Sinks.Files;

with Project_Tools.Files;
with Protocol_Support;
with Manual_Clocks;

package body Serialization_Tests is

   use Smtplib;
   package A renames Smtplib.Addresses;
   package H renames Smtplib.Headers;
   package M renames Smtplib.Messages;
   package MIME renames Smtplib.Mime;
   package Mem renames Smtplib.Message_Sources.Memory;
   package Src renames Smtplib.Message_Sources;
   package Ser renames Smtplib.Serialization;
   package Sinks renames Smtplib.Serialization.Sinks;
   package Clk renames Smtplib.Network.Clocks;
   package Res renames Smtplib.Results;
   package PS renames Protocol_Support;

   use type MIME.Transport_Class;
   use type MIME.Content_Transfer_Encoding;
   use type Res.Warning_Kind;
   use type Ser.Plan_Fingerprint;
   use type Ada.Directories.File_Size;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   --  0xC3 0xBC == U+00FC (u-umlaut), a two-octet UTF-8 sequence.
   U_Umlaut : constant String :=
     Character'Val (16#C3#) & Character'Val (16#BC#);

   ---------------------------------------------------------------------------
   --  Deterministic providers (fixed clock, counting id, sequential boundaries)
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
      Value := H.Value (H.Make_Message_Id ("msg-" & Img (Provider.N), "test.example"));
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

   Clock_Date : constant H.Header_Date :=
     H.Value (H.Make_Date (2020, H.January, 1, 0, 0, 0));

   ---------------------------------------------------------------------------
   --  Tracking content source: records Open/Close, configurable capabilities.
   ---------------------------------------------------------------------------

   type Tracking_Source
     (Buffer     : not null access constant Octet_Array;
      Rep        : Source_Repeatability;
      Known_Size : Boolean) is
     limited new Src.Content_Source with record
      Cursor : Natural := 0;
      Opens  : Natural := 0;
      Closes : Natural := 0;
   end record;

   overriding function Capabilities
     (S : Tracking_Source) return Src.Source_Capabilities is
     (Repeatability => S.Rep,
      Size          => (if S.Known_Size
                        then Exact_Size (Octet_Count (S.Buffer'Length))
                        else Unknown_Size),
      Seekable      => False,
      Stability     => Src.Stable);
   overriding procedure Open
     (S : in out Tracking_Source; Context : Src.Operation_Context;
      Result : out Src.Open_Outcome);
   overriding procedure Read
     (S : in out Tracking_Source; Into : out Octet_Array;
      Last : out Natural; Status : out Src.Read_Outcome);
   overriding procedure Close (S : in out Tracking_Source);
   overriding function Last_Error
     (S : Tracking_Source) return Smtplib.Errors.Error is
     (Src.Source_Error ("smtplib.content-source.test"));

   overriding procedure Open
     (S : in out Tracking_Source; Context : Src.Operation_Context;
      Result : out Src.Open_Outcome)
   is
      pragma Unreferenced (Context);
   begin
      S.Cursor := 0;
      S.Opens := S.Opens + 1;
      Result := Src.Opened;
   end Open;

   overriding procedure Read
     (S : in out Tracking_Source; Into : out Octet_Array;
      Last : out Natural; Status : out Src.Read_Outcome) is
   begin
      if S.Cursor >= S.Buffer'Length then
         Last := Into'First - 1;
         Status := Src.End_Of_Data;
      else
         declare
            N : constant Natural :=
              Natural'Min (Into'Length, S.Buffer'Length - S.Cursor);
         begin
            Into (Into'First .. Into'First + N - 1) :=
              S.Buffer (S.Buffer'First + S.Cursor
                        .. S.Buffer'First + S.Cursor + N - 1);
            Last := Into'First + N - 1;
            S.Cursor := S.Cursor + N;
            Status := Src.Data_Available;
         end;
      end if;
   end Read;

   overriding procedure Close (S : in out Tracking_Source) is
   begin
      S.Closes := S.Closes + 1;
   end Close;

   ---------------------------------------------------------------------------
   --  Small builder helpers
   ---------------------------------------------------------------------------

   function Hmbox (S : String) return A.Header_Mailbox is
     (A.Value (A.Parse_Header_Mailbox (S)));
   function Haddr (S : String) return A.Header_Address is
     (A.From_Mailbox (Hmbox (S)));
   function From1 (S : String) return H.Mailbox_List is
     (H.Append (H.Empty_Mailbox_List, Hmbox (S)));

   function Ok_Tree (R : MIME.Build_Result) return MIME.Mime_Tree is
   begin
      Assert (MIME.Is_Success (R), "tree build ok");
      return MIME.Value (R);
   end Ok_Tree;

   procedure Finalize_Msg
     (B : in out M.Message_Builder; Msg : out M.Finalized_Message;
      O : out M.Build_Outcome)
   is
      Clock : Fixed_Clock := (D => Clock_Date);
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
   begin
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
   end Finalize_Msg;

   --  Set the common headers (From/To/Subject/Date/Message-ID) on a builder.
   procedure Common_Headers (B : in out M.Message_Builder; Subject : String) is
      O : M.Build_Outcome;
   begin
      M.Set_From (B, From1 ("alice@example.com"));
      M.Add_To (B, Haddr ("bob@example.com"), O);
      M.Set_Subject (B, H.Value (H.Make_Semantic_Text (Subject)));
      M.Set_Date (B, H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      M.Set_Message_Id (B, H.Value (H.Make_Message_Id ("fixed", "example.com")));
   end Common_Headers;

   function Ok_Plan
     (Msg  : M.Finalized_Message;
      Prof : Ser.Serialization_Profile := Ser.Default_Profile)
      return Ser.Serialization_Plan
   is
      PO : constant Ser.Plan_Outcome := Ser.Plan (Msg, Prof);
   begin
      Assert (Ser.Is_Success (PO), "plan ok");
      return Ser.Value (PO);
   end Ok_Plan;

   --  Serialize to an in-memory buffer and return the produced octets as text.
   function Serialize_To_String
     (Msg : M.Finalized_Message; Plan : Ser.Serialization_Plan) return String
   is
      Buf : aliased Octet_Array := [1 .. 65_536 => 0];
      MS  : Sinks.Memory_Sink (Buf'Access);
      O   : Ser.Serialize_Outcome;
   begin
      Ser.Serialize (Msg, Plan, MS, Ser.Default_Context, O);
      Assert (Ser.Is_Success (O), "serialize ok");
      return Sinks.To_String (MS);
   end Serialize_To_String;

   function Contains (Haystack, Needle : String) return Boolean is
   begin
      if Needle'Length = 0 then
         return True;
      end if;
      for I in Haystack'First .. Haystack'Last - Needle'Length + 1 loop
         if Haystack (I .. I + Needle'Length - 1) = Needle then
            return True;
         end if;
      end loop;
      return False;
   end Contains;

   function Load_Fixture (Name : String) return String is
      Root : constant String :=
        Project_Tools.Files.Find_Root_Upward
          (Ada.Directories.Current_Directory, "smtplib.gpr");
   begin
      return Project_Tools.Files.Read_Raw_File
        (Root & "/smtplib_tests/tests/fixtures/mime/" & Name);
   end Load_Fixture;

   ---------------------------------------------------------------------------
   --  SER-PLAIN-001: byte-exact text/plain against a fixture; exact size.
   ---------------------------------------------------------------------------

   procedure Test_Text_Plain (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Bytes : aliased constant Octet_Array := PS.Bytes ("Hello");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Common_Headers (B, "Hi");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");

      declare
         P   : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         Txt : constant String := Serialize_To_String (Msg, P);
      begin
         Assert (Txt = Load_Fixture ("text_plain.eml"),
                 "byte-exact text/plain output matches fixture");
         Assert (Ser.Is_Exact_Size (P), "plan size is exact");
         Assert (Ser.Exact_Size (P) = Octet_Count (Txt'Length),
                 "plan exact size equals produced length");
         Assert (Ser.Transport_Requirement (P) = MIME.Seven_Bit,
                 "7bit transport");
         Assert (not Ser.Requires_Smtputf8 (P), "no smtputf8");
      end;
   end Test_Text_Plain;

   ---------------------------------------------------------------------------
   --  SER-HTML-001: byte-exact text/html against a fixture.
   ---------------------------------------------------------------------------

   procedure Test_Text_Html (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Bytes : aliased constant Octet_Array := PS.Bytes ("<p>hi</p>");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Html, MIME.CTE_7bit, Src_H'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Common_Headers (B, "Page");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      declare
         P : constant Ser.Serialization_Plan := Ok_Plan (Msg);
      begin
         Assert (Serialize_To_String (Msg, P) = Load_Fixture ("text_html.eml"),
                 "byte-exact text/html output matches fixture");
      end;
   end Test_Text_Html;

   ---------------------------------------------------------------------------
   --  SER-EW-001: a non-ASCII subject is encoded-word encoded (Modern profile).
   ---------------------------------------------------------------------------

   procedure Test_Encoded_Word_Subject (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Bytes : aliased constant Octet_Array := PS.Bytes ("x");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Common_Headers (B, "Gr" & U_Umlaut & "n");   --  "Grün"
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      declare
         P   : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         Txt : constant String := Serialize_To_String (Msg, P);
         Found_Subj : Boolean := False;
      begin
         Assert (Contains (Txt, "Subject: =?UTF-8?"),
                 "subject rendered as an encoded word");
         Assert (not Contains (Txt, U_Umlaut),
                 "no raw non-ASCII in the Modern-profile output");
         --  A Subject header decision reports it uses encoded words.
         for I in 1 .. Ser.Header_Decision_Count (P) loop
            if Ser.Header_Name (P, I) = "Subject" then
               Found_Subj := True;
               Assert (Ser.Header_Uses_Encoded_Words (P, I),
                       "Subject decision records encoded words");
            end if;
         end loop;
         Assert (Found_Subj, "Subject header decision present");
         Assert (not Ser.Requires_Smtputf8 (P),
                 "encoded words keep the transport ASCII (no SMTPUTF8)");
      end;
   end Test_Encoded_Word_Subject;

   ---------------------------------------------------------------------------
   --  SER-NATIVE-001: Native_Utf8 emits the subject verbatim and needs SMTPUTF8.
   ---------------------------------------------------------------------------

   procedure Test_Native_Utf8 (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Bytes : aliased constant Octet_Array := PS.Bytes ("x");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Common_Headers (B, "Gr" & U_Umlaut & "n");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      declare
         P   : constant Ser.Serialization_Plan := Ok_Plan (Msg, Ser.Native_Utf8);
         Txt : constant String := Serialize_To_String (Msg, P);
      begin
         Assert (Contains (Txt, "Subject: Gr" & U_Umlaut & "n"),
                 "native UTF-8 subject emitted verbatim");
         Assert (Ser.Requires_Smtputf8 (P), "native UTF-8 needs SMTPUTF8");
      end;
   end Test_Native_Utf8;

   --  Build a nested multipart/mixed[ alternative[plain,html], base64-attach ].
   procedure Build_Mixed
     (Plain, Html, Att : not null MIME.Content_Reference;
      Att_Enc          : MIME.Content_Transfer_Encoding;
      Tree             : out MIME.Mime_Tree)
   is
      Alt : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Multipart
                   (MIME.Multipart_Alternative,
                    [Ok_Tree (MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit, Plain)),
                     Ok_Tree (MIME.Make_Discrete (MIME.Text_Html, MIME.CTE_7bit, Html))]));
      Attach : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Application_Octet_Stream, Att_Enc, Att));
   begin
      Tree := Ok_Tree (MIME.Make_Multipart (MIME.Multipart_Mixed, [Alt, Attach]));
   end Build_Mixed;

   ---------------------------------------------------------------------------
   --  SER-MIXED-001: multipart/mixed + base64 attachment; exact size verified
   --  against a counting sink; determinism (bytes + fingerprint).
   ---------------------------------------------------------------------------

   procedure Test_Multipart_Mixed (T : in out Fixture) is
      pragma Unreferenced (T);
      PB : aliased constant Octet_Array := PS.Bytes ("plain part");
      HB : aliased constant Octet_Array := PS.Bytes ("<b>rich</b>");
      AB : aliased constant Octet_Array := PS.Bytes ("BINARYBODYDATA!");
      PSrc : aliased Mem.Memory_Source (PB'Access);
      HSrc : aliased Mem.Memory_Source (HB'Access);
      ASrc : aliased Mem.Memory_Source (AB'Access);
      Root : MIME.Mime_Tree;
      B    : M.Message_Builder := M.New_Builder;
      Msg  : M.Finalized_Message;
      O    : M.Build_Outcome;
   begin
      Build_Mixed (PSrc'Unchecked_Access, HSrc'Unchecked_Access,
                   ASrc'Unchecked_Access, MIME.CTE_Base64, Root);
      Common_Headers (B, "Mixed");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");

      declare
         P   : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         Txt : constant String := Serialize_To_String (Msg, P);
         Cnt : Sinks.Counting_Sink;
         SO  : Ser.Serialize_Outcome;
      begin
         Assert (Ser.Is_Exact_Size (P),
                 "fully exact + base64 message has an exact size");
         --  Counting sink byte count equals the plan's exact size.
         Ser.Serialize (Msg, P, Cnt, Ser.Default_Context, SO);
         Assert (Ser.Is_Success (SO), "serialize to counting sink ok");
         Assert (Sinks.Count (Cnt) = Ser.Exact_Size (P),
                 "counting-sink byte count == plan exact size");
         Assert (Octet_Count (Txt'Length) = Ser.Exact_Size (P),
                 "produced length == plan exact size");
         Assert (Contains (Txt, "Content-Transfer-Encoding: base64"),
                 "attachment carries base64 transfer encoding");
         Assert (Contains (Txt, "multipart/mixed; boundary="),
                 "root multipart boundary parameter present");
         Assert (Contains (Txt, "multipart/alternative; boundary="),
                 "nested alternative boundary present");
         --  Determinism: a second serialize yields byte-identical output.
         declare
            Txt2 : constant String := Serialize_To_String (Msg, P);
            P2   : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         begin
            Assert (Txt = Txt2, "serializing twice is byte-identical (SER-001)");
            Assert (Ser.Fingerprint (P) = Ser.Fingerprint (P2),
                    "same message + profile => same fingerprint");
         end;
      end;
   end Test_Multipart_Mixed;

   ---------------------------------------------------------------------------
   --  SER-PARAM-001: a long non-ASCII filename uses RFC 2231 extended encoding
   --  with continuation segments.
   ---------------------------------------------------------------------------

   procedure Test_Long_Parameter (T : in out Fixture) is
      pragma Unreferenced (T);
      Long_Name : constant String :=
        [1 .. 40 => 'a'] & U_Umlaut & [1 .. 40 => 'b'];
      Body_Bytes : aliased constant Octet_Array := PS.Bytes ("data");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Disp  : constant MIME.Content_Disposition :=
        MIME.Value (MIME.Make_Disposition (MIME.Attachment, Filename => Long_Name));
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Application_Octet_Stream, MIME.CTE_Base64,
                    Src_H'Unchecked_Access, Disposition => Disp));
      B     : M.Message_Builder := M.New_Builder;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Common_Headers (B, "Attach");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      declare
         P   : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         Txt : constant String := Serialize_To_String (Msg, P);
      begin
         Assert (Contains (Txt, "filename*0*=UTF-8''"),
                 "long non-ASCII filename uses RFC 2231 extended encoding");
         Assert (Contains (Txt, "filename*1*="),
                 "long filename is split into continuation segments");
      end;
   end Test_Long_Parameter;

   ---------------------------------------------------------------------------
   --  SER-BCC-001: the Bcc header is omitted from the serialized output.
   ---------------------------------------------------------------------------

   procedure Test_Bcc_Omitted (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Bytes : aliased constant Octet_Array := PS.Bytes ("x");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Common_Headers (B, "NoBcc");
      M.Add_Bcc (B, Haddr ("secret@example.com"), O);
      Assert (M.Is_Success (O), "add bcc");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      declare
         P   : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         Txt : constant String := Serialize_To_String (Msg, P);
      begin
         Assert (not Contains (Txt, "Bcc:"),
                 "Bcc header omitted from serialized output");
         Assert (not Contains (Txt, "secret@example.com"),
                 "Bcc recipient not present in serialized headers");
      end;
   end Test_Bcc_Omitted;

   ---------------------------------------------------------------------------
   --  SER-QP-001: a quoted-printable part yields a non-exact (upper-bound) size
   --  with an Exact_Size_Unavailable warning.
   ---------------------------------------------------------------------------

   procedure Test_Qp_Non_Exact (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Bytes : aliased constant Octet_Array := PS.Bytes ("caf" & U_Umlaut);
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Plain, MIME.CTE_Quoted_Printable,
                    Src_H'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Common_Headers (B, "QP");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      declare
         P    : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         Have : Boolean := False;
         W    : constant Res.Warning_List := Ser.Warnings (P);
      begin
         Assert (not Ser.Is_Exact_Size (P),
                 "quoted-printable size is content-dependent (not exact)");
         Assert (Ser.Serialized_Size (P).Determinacy = At_Most,
                 "quoted-printable size is an upper bound");
         for I in 1 .. Res.Length (W) loop
            if Res.Kind (Res.Element (W, I)) = Res.Exact_Size_Unavailable then
               Have := True;
            end if;
         end loop;
         Assert (Have, "Exact_Size_Unavailable warning recorded");
         --  Serialization still succeeds (no exact-size check to enforce).
         declare
            Ignored : constant String := Serialize_To_String (Msg, P);
         begin
            Assert (Ignored'Length > 0, "QP message serializes");
         end;
      end;
   end Test_Qp_Non_Exact;

   ---------------------------------------------------------------------------
   --  SER-CRLF-001: every line break in the output is a canonical CRLF.
   ---------------------------------------------------------------------------

   procedure Test_Canonical_Crlf (T : in out Fixture) is
      pragma Unreferenced (T);
      PB : aliased constant Octet_Array := PS.Bytes ("plain");
      HB : aliased constant Octet_Array := PS.Bytes ("<i>x</i>");
      AB : aliased constant Octet_Array := PS.Bytes ("0123456789ABCDEF0123456789");
      PSrc : aliased Mem.Memory_Source (PB'Access);
      HSrc : aliased Mem.Memory_Source (HB'Access);
      ASrc : aliased Mem.Memory_Source (AB'Access);
      Root : MIME.Mime_Tree;
      B    : M.Message_Builder := M.New_Builder;
      Msg  : M.Finalized_Message;
      O    : M.Build_Outcome;
   begin
      Build_Mixed (PSrc'Unchecked_Access, HSrc'Unchecked_Access,
                   ASrc'Unchecked_Access, MIME.CTE_Base64, Root);
      Common_Headers (B, "CRLF");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      declare
         P   : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         Txt : constant String := Serialize_To_String (Msg, P);
      begin
         for I in Txt'Range loop
            if Txt (I) = ASCII.CR then
               Assert (I < Txt'Last and then Txt (I + 1) = ASCII.LF,
                       "every CR is followed by LF");
            elsif Txt (I) = ASCII.LF then
               Assert (I > Txt'First and then Txt (I - 1) = ASCII.CR,
                       "every LF is preceded by CR");
            end if;
         end loop;
      end;
   end Test_Canonical_Crlf;

   ---------------------------------------------------------------------------
   --  SER-003-001: the bare output has NO SMTP dot-stuffing; feeding it through
   --  the DATA adapter dot-stuffs and appends the CRLF.CRLF terminator.
   ---------------------------------------------------------------------------

   procedure Test_Data_Framing_Separation (T : in out Fixture) is
      pragma Unreferenced (T);
      --  A body line beginning with '.' is the dot-stuffing witness.
      Body_Bytes : aliased constant Octet_Array :=
        PS.Bytes (".hidden" & CRLF & "tail");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Common_Headers (B, "Dot");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");

      declare
         P    : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         Bare : constant String := Serialize_To_String (Msg, P);
      begin
         --  Bare serializer output: dot NOT stuffed, no terminator.
         Assert (Contains (Bare, CRLF & ".hidden" & CRLF),
                 "bare output keeps the single leading dot (no dot-stuffing)");
         Assert (not Contains (Bare, CRLF & "..hidden"),
                 "bare output is not dot-stuffed (SER-003)");
         Assert (Bare (Bare'Last - 2 .. Bare'Last) /= CRLF & ".",
                 "bare output carries no DATA terminator");

         --  Through the DATA adapter: dot-stuffed + CRLF.CRLF terminated.
         declare
            Cap  : aliased PS.Capturing_Sink;
            DA   : Sinks.Data_Adapter (Cap'Access);
            SO   : Ser.Serialize_Outcome;
            OkF  : Boolean;
         begin
            Ser.Serialize (Msg, P, DA, Ser.Default_Context, SO);
            Assert (Ser.Is_Success (SO), "serialize through DATA adapter ok");
            Sinks.Finish (DA, OkF);
            Assert (OkF, "DATA adapter finish ok");
            declare
               Framed : constant String := PS.Captured (Cap);
            begin
               Assert (Contains (Framed, CRLF & "..hidden" & CRLF),
                       "DATA adapter dot-stuffs the leading dot");
               Assert (Framed (Framed'Last - 4 .. Framed'Last)
                         = CRLF & "." & CRLF,
                       "DATA adapter appends the CRLF.CRLF terminator");
            end;
         end;
      end;
   end Test_Data_Framing_Separation;

   ---------------------------------------------------------------------------
   --  SER-BDAT-001: the BDAT adapter frames the message into length-prefixed
   --  chunks ending in a LAST chunk; the payload total equals the message size.
   ---------------------------------------------------------------------------

   procedure Test_Bdat_Framing (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Bytes : aliased constant Octet_Array := PS.Bytes ("chunk me please");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Common_Headers (B, "Bdat");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      declare
         P    : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         Cap  : aliased PS.Capturing_Sink;
         BA   : Sinks.Bdat_Adapter (Cap'Access, Chunk_Size => 16);
         SO   : Ser.Serialize_Outcome;
         OkF  : Boolean;
      begin
         Ser.Serialize (Msg, P, BA, Ser.Default_Context, SO);
         Assert (Ser.Is_Success (SO), "serialize through BDAT adapter ok");
         Sinks.Finish (BA, OkF);
         Assert (OkF, "BDAT finish ok");
         Assert (Sinks.Payload_Count (BA) = Ser.Exact_Size (P),
                 "BDAT payload total equals the serialized message size");
         declare
            Framed : constant String := PS.Captured (Cap);
         begin
            Assert (Contains (Framed, "BDAT "), "BDAT chunk headers present");
            Assert (Contains (Framed, "LAST"), "final chunk marked LAST");
         end;
      end;
   end Test_Bdat_Framing;

   ---------------------------------------------------------------------------
   --  SER-CLOSE-001: a mid-stream sink failure still closes the content source
   --  and reports a structured failure with the entity path.
   ---------------------------------------------------------------------------

   procedure Test_Source_Closed_On_Failure (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Bytes : aliased constant Octet_Array := PS.Bytes ("Hello");
      TS : aliased Tracking_Source
        (Body_Bytes'Access, Reopenable, Known_Size => True);
      Root : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Plain, MIME.CTE_7bit, TS'Unchecked_Access));
      B    : M.Message_Builder := M.New_Builder;
      Msg  : M.Finalized_Message;
      O    : M.Build_Outcome;
   begin
      Common_Headers (B, "Fail");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      declare
         P    : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         Full : constant Octet_Count := Ser.Exact_Size (P);
         --  Budget lets every header through but refuses the body Put.
         FS   : PS.Failing_Sink := PS.Make_Failing (Natural (Full) - 1);
         SO   : Ser.Serialize_Outcome;
      begin
         Ser.Serialize (Msg, P, FS, Ser.Default_Context, SO);
         Assert (not Ser.Is_Success (SO), "serialization fails on sink refusal");
         Assert (TS.Opens = 1, "source was opened");
         Assert (TS.Closes >= 1, "source was closed after the failure");
         Assert (Ser.Failing_Entity_Path (SO) = "/",
                 "failing entity path reported");
      end;
   end Test_Source_Closed_On_Failure;

   ---------------------------------------------------------------------------
   --  SER-CANCEL-001: a tripped cancellation token stops serialization and
   --  closes the content source.
   ---------------------------------------------------------------------------

   procedure Test_Cancellation (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Bytes : aliased constant Octet_Array := PS.Bytes ("Hello");
      TS : aliased Tracking_Source
        (Body_Bytes'Access, Reopenable, Known_Size => True);
      Root : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Plain, MIME.CTE_7bit, TS'Unchecked_Access));
      B    : M.Message_Builder := M.New_Builder;
      Msg  : M.Finalized_Message;
      O    : M.Build_Outcome;
      Tok  : aliased Manual_Clocks.Manual_Token :=
        Manual_Clocks.Create_Token;
   begin
      Common_Headers (B, "Cancel");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      Manual_Clocks.Request_Cancel (Tok);
      declare
         P   : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         Ctx : constant Ser.Serialization_Context :=
           Clk.Make_Context (Cancel => Tok'Access);
         Buf : aliased Octet_Array := [1 .. 4096 => 0];
         MS  : Sinks.Memory_Sink (Buf'Access);
         SO  : Ser.Serialize_Outcome;
      begin
         Ser.Serialize (Msg, P, MS, Ctx, SO);
         Assert (not Ser.Is_Success (SO), "cancelled serialization fails");
         Assert (TS.Closes >= 1, "source closed after cancellation");
      end;
   end Test_Cancellation;

   ---------------------------------------------------------------------------
   --  SER-FILE-001: the file sink writes the serialized message to disk.
   ---------------------------------------------------------------------------

   procedure Test_File_Sink (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Bytes : aliased constant Octet_Array := PS.Bytes ("Hello");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
      Path  : constant String := "serialization_file_sink.tmp";
   begin
      Common_Headers (B, "File");
      M.Set_Mime_Root (B, Root);
      Finalize_Msg (B, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      declare
         P   : constant Ser.Serialization_Plan := Ok_Plan (Msg);
         FSk : Smtplib.Serialization.Sinks.Files.File_Sink;
         SO  : Ser.Serialize_Outcome;
      begin
         Smtplib.Serialization.Sinks.Files.Create (FSk, Path);
         Assert (Smtplib.Serialization.Sinks.Files.Is_Valid (FSk),
                 "file sink opened");
         Ser.Serialize (Msg, P, FSk, Ser.Default_Context, SO);
         Assert (Ser.Is_Success (SO), "serialize to file ok");
         Smtplib.Serialization.Sinks.Files.Close (FSk);
         Assert (Smtplib.Serialization.Sinks.Files.Count (FSk)
                   = Ser.Exact_Size (P),
                 "file sink wrote exactly the serialized size");
         Assert (Ada.Directories.Size (Path)
                   = Ada.Directories.File_Size (Ser.Exact_Size (P)),
                 "file on disk has the serialized size");
         Ada.Directories.Delete_File (Path);
      end;
   end Test_File_Sink;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test (Caller.Create
        ("SER-PLAIN-001: byte-exact text/plain serialization",
         Test_Text_Plain'Access));
      Suite.Add_Test (Caller.Create
        ("SER-HTML-001: byte-exact text/html serialization",
         Test_Text_Html'Access));
      Suite.Add_Test (Caller.Create
        ("SER-EW-001: non-ASCII subject encoded-word encoded",
         Test_Encoded_Word_Subject'Access));
      Suite.Add_Test (Caller.Create
        ("SER-NATIVE-001: Native_Utf8 verbatim subject needs SMTPUTF8",
         Test_Native_Utf8'Access));
      Suite.Add_Test (Caller.Create
        ("SER-MIXED-001: multipart/mixed + base64, exact size + determinism",
         Test_Multipart_Mixed'Access));
      Suite.Add_Test (Caller.Create
        ("SER-PARAM-001: long non-ASCII filename extended encoding",
         Test_Long_Parameter'Access));
      Suite.Add_Test (Caller.Create
        ("SER-BCC-001: Bcc omitted from serialized headers",
         Test_Bcc_Omitted'Access));
      Suite.Add_Test (Caller.Create
        ("SER-QP-001: quoted-printable yields non-exact size + warning",
         Test_Qp_Non_Exact'Access));
      Suite.Add_Test (Caller.Create
        ("SER-CRLF-001: canonical CRLF throughout the output",
         Test_Canonical_Crlf'Access));
      Suite.Add_Test (Caller.Create
        ("SER-003-001: no dot-stuffing bare; dot-stuffed + terminated via DATA",
         Test_Data_Framing_Separation'Access));
      Suite.Add_Test (Caller.Create
        ("SER-BDAT-001: BDAT adapter length-prefixed framing",
         Test_Bdat_Framing'Access));
      Suite.Add_Test (Caller.Create
        ("SER-CLOSE-001: source closed on mid-stream sink failure",
         Test_Source_Closed_On_Failure'Access));
      Suite.Add_Test (Caller.Create
        ("SER-CANCEL-001: cancellation stops and closes the source",
         Test_Cancellation'Access));
      Suite.Add_Test (Caller.Create
        ("SER-FILE-001: file sink writes the serialized message",
         Test_File_Sink'Access));
   end Add_Tests;

end Serialization_Tests;
