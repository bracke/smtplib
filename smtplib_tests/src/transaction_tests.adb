with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Addresses;
with Smtplib.Capabilities;
with Smtplib.Envelopes;
with Smtplib.Errors;
with Smtplib.Headers;
with Smtplib.Limits;
with Smtplib.Message_Sources;
with Smtplib.Message_Sources.Memory;
with Smtplib.Messages;
with Smtplib.Mime;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Connectors;
with Smtplib.Network.Resolution;
with Smtplib.Protocol_Replies;
with Smtplib.Serialization;
with Smtplib.Sessions;
with Smtplib.Transactions;

with Scripted_Servers;
with Tls_Doubles;

package body Transaction_Tests is

   use Smtplib;
   package A renames Smtplib.Addresses;
   package Cap renames Smtplib.Capabilities;
   package Env renames Smtplib.Envelopes;
   package Errors renames Smtplib.Errors;
   package H renames Smtplib.Headers;
   package Clk renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Connectors renames Smtplib.Network.Connectors;
   package Net renames Smtplib.Network;
   package Mem renames Smtplib.Message_Sources.Memory;
   package Src renames Smtplib.Message_Sources;
   package M renames Smtplib.Messages;
   package MIME renames Smtplib.Mime;
   package R renames Smtplib.Protocol_Replies;
   package Res renames Smtplib.Network.Resolution;
   package Ser renames Smtplib.Serialization;
   package Sess renames Smtplib.Sessions;
   package Txn renames Smtplib.Transactions;
   package SS renames Scripted_Servers;
   package TD renames Tls_Doubles;

   use type Errors.Error_Kind;
   use type Txn.Recipient_Status;
   use type Txn.Delivery_Outcome;
   use type Txn.Content_Framing;
   use type Txn.Body_Encoding;
   use type Txn.Content_Boundary;
   use type SS.Script;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   Def : constant Smtplib.Limits.Resource_Limits :=
     Smtplib.Limits.Normal_Submission_Defaults;

   --  0xC3 0xBC == U+00FC (u-umlaut), a two-octet UTF-8 sequence.
   U_Umlaut : constant String :=
     Character'Val (16#C3#) & Character'Val (16#BC#);

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   ---------------------------------------------------------------------------
   --  Capabilities from an EHLO reply
   ---------------------------------------------------------------------------

   function Make_Reply (Msg : String) return R.Reply is
      P : R.Reply_Parser := R.New_Parser (Def);
      C : Natural;
   begin
      R.Feed (P, Bytes (Msg), C);
      return R.Current_Reply (P);
   end Make_Reply;

   function Make_Caps
     (Ehlo : String; Gen : Cap.Generation_Number := 1) return Cap.Capability_Set
   is
      O : constant Cap.Parse_Outcome :=
        Cap.Parse (Make_Reply (Ehlo), Def, Generation => Gen);
   begin
      return Cap.Snapshot (O);
   end Make_Caps;

   ---------------------------------------------------------------------------
   --  Message + plan builders
   ---------------------------------------------------------------------------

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
      Value := H.Value (H.Make_Message_Id ("m", "test.example"));
   end Next_Message_Id;

   type Seq_Boundaries is new M.Boundary_Provider with record
      N : Natural := 0;
   end record;
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter);
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter) is
   begin
      Value := M.Make_Boundary ("b0");
      Provider.N := Provider.N + 1;
   end Next_Boundary;

   function Hmbox (S : String) return A.Header_Mailbox is
     (A.Value (A.Parse_Header_Mailbox (S)));
   function From1 (S : String) return H.Mailbox_List is
     (H.Append (H.Empty_Mailbox_List, Hmbox (S)));

   procedure Common_Headers (B : in out M.Message_Builder; Subject : String) is
      O : M.Build_Outcome;
   begin
      M.Set_From (B, From1 ("alice@example.com"));
      M.Add_To (B, A.From_Mailbox (Hmbox ("bob@example.com")), O);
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

   --  A plan for a text/plain message with a chosen transfer encoding.
   function Text_Plan
     (Enc     : MIME.Content_Transfer_Encoding := MIME.CTE_7bit;
      Subject : String := "Hi";
      Prof    : Ser.Serialization_Profile := Ser.Default_Profile)
      return Ser.Serialization_Plan
   is
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hello world");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Tree  : constant MIME.Build_Result :=
        MIME.Make_Discrete (MIME.Text_Plain, Enc, Src_H'Unchecked_Access);
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock :=
        (D => H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Assert (MIME.Is_Success (Tree), "tree ok");
      Common_Headers (B, Subject);
      M.Set_Mime_Root (B, MIME.Value (Tree));
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      return Ok_Plan (Msg, Prof);
   end Text_Plan;

   --  A plan for a binary application/octet-stream message.
   function Binary_Plan return Ser.Serialization_Plan is
      Body_Bytes : aliased constant Octet_Array :=
        [16#00#, 16#01#, 16#02#, 16#FF#, 16#0D#, 16#0A#, 16#2E#, 16#80#];
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Tree  : constant MIME.Build_Result :=
        MIME.Make_Discrete
          (MIME.Application_Octet_Stream, MIME.CTE_Binary,
           Src_H'Unchecked_Access);
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock :=
        (D => H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
   begin
      Assert (MIME.Is_Success (Tree), "binary tree ok");
      Common_Headers (B, "Bin");
      M.Set_Mime_Root (B, MIME.Value (Tree));
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "binary finalize ok");
      return Ok_Plan (Msg);
   end Binary_Plan;

   ---------------------------------------------------------------------------
   --  Envelope builders
   ---------------------------------------------------------------------------

   function Rpath (S : String) return A.Reverse_Path is
     (A.Value (A.Parse_Reverse_Path (S)));
   function Fpath (S : String) return A.Forward_Path is
     (A.Value (A.Parse_Forward_Path (S)));

   --  An envelope with the given recipients (no DSN).
   function Make_Envelope (Recipients : Positive) return Env.Envelope is
      E : Env.Envelope := Env.Create_Envelope (Rpath ("<alice@example.com>"));
   begin
      for I in 1 .. Recipients loop
         declare
            AR : constant Env.Add_Result :=
              Env.Add_Recipient
                (E, Fpath ("<user" & Character'Val (Character'Pos ('0') + I)
                           & "@example.com>"));
         begin
            Assert (Env.Is_Success (AR), "add recipient");
            E := Env.Value (AR);
         end;
      end loop;
      return E;
   end Make_Envelope;

   ---------------------------------------------------------------------------
   --  Content sources for Execute
   ---------------------------------------------------------------------------

   --  A source that yields some octets then fails (models a content-transfer
   --  failure before the terminator).
   type Failing_Source
     (Buffer : not null access constant Octet_Array; Fail_After : Natural) is
     limited new Src.Content_Source with record
      Cursor : Natural := 0;
   end record;
   overriding function Capabilities
     (S : Failing_Source) return Src.Source_Capabilities is
     (Repeatability => Random_Access,
      Size          => Exact_Size (Octet_Count (S.Buffer'Length)),
      Seekable      => False,
      Stability     => Src.Stable);
   overriding procedure Open
     (S : in out Failing_Source; Context : Src.Operation_Context;
      Result : out Src.Open_Outcome);
   overriding procedure Read
     (S : in out Failing_Source; Into : out Octet_Array;
      Last : out Natural; Status : out Src.Read_Outcome);
   overriding procedure Close (S : in out Failing_Source) is null;
   overriding function Last_Error
     (S : Failing_Source) return Errors.Error is
     (Src.Source_Error ("smtplib.transaction.test-source-fail"));

   overriding procedure Open
     (S : in out Failing_Source; Context : Src.Operation_Context;
      Result : out Src.Open_Outcome)
   is
      pragma Unreferenced (Context);
   begin
      S.Cursor := 0;
      Result := Src.Opened;
   end Open;

   overriding procedure Read
     (S : in out Failing_Source; Into : out Octet_Array;
      Last : out Natural; Status : out Src.Read_Outcome) is
   begin
      if S.Cursor >= S.Fail_After then
         Last := Into'First - 1;
         Status := Src.Read_Failed;
         return;
      end if;
      declare
         N : constant Natural :=
           Natural'Min (Into'Length, S.Fail_After - S.Cursor);
      begin
         Into (Into'First .. Into'First + N - 1) :=
           S.Buffer (S.Buffer'First + S.Cursor
                     .. S.Buffer'First + S.Cursor + N - 1);
         Last := Into'First + N - 1;
         S.Cursor := S.Cursor + N;
         Status := Src.Data_Available;
      end;
   end Read;

   ---------------------------------------------------------------------------
   --  Session doubles + open helper
   ---------------------------------------------------------------------------

   type Fixed_Resolver is limited new Res.Resolver with null record;
   overriding procedure Resolve
     (This       : in out Fixed_Resolver;
      Host       : Net.Host_Name;
      Preference : Net.Family_Preference;
      Context    : Clk.Operation_Context;
      Addresses  : out Res.Resolved_Addresses;
      Status     : out Res.Resolve_Status);
   overriding procedure Resolve
     (This       : in out Fixed_Resolver;
      Host       : Net.Host_Name;
      Preference : Net.Family_Preference;
      Context    : Clk.Operation_Context;
      Addresses  : out Res.Resolved_Addresses;
      Status     : out Res.Resolve_Status)
   is
      pragma Unreferenced (This, Host, Preference, Context);
   begin
      Addresses := Res.Empty_Addresses;
      Addresses :=
        Res.Append (Addresses, Net.Make_IPv4_Address (127, 0, 0, 1, 25));
      Status := Res.Resolved;
   end Resolve;

   type Fixed_Connector is limited new Connectors.Connector with record
      Conn : Conns.Connection_Reference := null;
   end record;
   overriding procedure Connect
     (This          : in out Fixed_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status);
   overriding procedure Connect
     (This          : in out Fixed_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status)
   is
      pragma Unreferenced (Target, Endpoint_Info, Context);
   begin
      Conn := This.Conn;
      Status := Connectors.Connected;
   end Connect;

   function Endpoint return Net.Endpoint is
     (Net.Make_Endpoint
        ("mail.example.com", 25, Net.Plaintext, "client.example",
         "mail.example.com"));

   --  Open a ready session against a script whose first steps are the greeting
   --  and EHLO.
   procedure Open_Session
     (C    : aliased in out SS.Scripted_Connection;
      Rslv : aliased in out Fixed_Resolver;
      Cnr  : aliased in out Fixed_Connector;
      S    : in out Sess.Session;
      Script : SS.Script)
   is
      Ctx    : Clk.Operation_Context;
      Open_R : Sess.Open_Result;
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (S, Sess.Make_Config (Endpoint),
         Sess.Make_Backends (Rslv'Access, Cnr'Access), Ctx, Open_R);
      Assert (Sess.Is_Open (Open_R), "session opened for transaction");
   end Open_Session;

   --  A capability EHLO line set that advertises common extensions.
   function Ehlo_Reply
     (Pipelining : Boolean := False;
      Size       : Boolean := True;
      Eight_Bit  : Boolean := False;
      Chunking   : Boolean := False;
      Dsn        : Boolean := False;
      Utf8       : Boolean := False) return String
   is
      Text : String (1 .. 1) := (others => ' ');
      pragma Unreferenced (Text);
      Acc : constant String := SS.Cont (250, "mail.example.com Hello");
   begin
      return Acc
        & (if Pipelining then SS.Cont (250, "PIPELINING") else "")
        & (if Size then SS.Cont (250, "SIZE 10000000") else "")
        & (if Eight_Bit then SS.Cont (250, "8BITMIME") else "")
        & (if Chunking then SS.Cont (250, "CHUNKING")
                            & SS.Cont (250, "BINARYMIME") else "")
        & (if Dsn then SS.Cont (250, "DSN") else "")
        & (if Utf8 then SS.Cont (250, "SMTPUTF8") else "")
        & SS.Line (250, "HELP");
   end Ehlo_Reply;

   Ctx : Clk.Operation_Context;

   ---------------------------------------------------------------------------
   --  SMTP-PREP-001: SIZE / BODY=8BITMIME computed for a plan
   ---------------------------------------------------------------------------

   procedure Test_Prepare_Size_Body (T : in out Fixture) is
      pragma Unreferenced (T);
      Caps : constant Cap.Capability_Set :=
        Make_Caps (Ehlo_Reply (Size => True, Eight_Bit => True));
      Plan : constant Ser.Serialization_Plan := Text_Plan (MIME.CTE_8bit);
      Envl : constant Env.Envelope := Make_Envelope (1);
      PO   : constant Txn.Prepare_Outcome := Txn.Prepare (Caps, Envl, Plan);
   begin
      Assert (Txn.Is_Success (PO), "prepare succeeds");
      declare
         P : constant Txn.Prepared_Transaction := Txn.Value (PO);
      begin
         Assert (Txn.Body_Kind (P) = Txn.Body_8bitmime, "BODY=8BITMIME chosen");
         Assert (Txn.Announces_Size (P), "SIZE announced");
         Assert (Txn.Announced_Size (P) = Ser.Exact_Size (Plan),
                 "announced size equals plan exact size");
         Assert (Txn.Framing (P) = Txn.Framing_Data, "DATA framing");
         declare
            MP : constant String := Txn.Mail_Parameters (P);
         begin
            Assert
              (MP'Length > 0 and then MP (MP'First .. MP'First + 4) = "SIZE=",
               "MAIL params begin with SIZE=");
         end;
      end;
   end Test_Prepare_Size_Body;

   ---------------------------------------------------------------------------
   --  SMTP-PREP-002: SMTPUTF8 required + unsupported => failure
   ---------------------------------------------------------------------------

   procedure Test_Prepare_Smtputf8 (T : in out Fixture) is
      pragma Unreferenced (T);
      Plan : constant Ser.Serialization_Plan :=
        Text_Plan (MIME.CTE_7bit, "H" & U_Umlaut, Ser.Native_Utf8);
      Envl : constant Env.Envelope := Make_Envelope (1);
      With_Utf8    : constant Cap.Capability_Set :=
        Make_Caps (Ehlo_Reply (Utf8 => True));
      Without_Utf8 : constant Cap.Capability_Set :=
        Make_Caps (Ehlo_Reply (Utf8 => False));
      PO_Ok   : constant Txn.Prepare_Outcome :=
        Txn.Prepare (With_Utf8, Envl, Plan);
      PO_Fail : constant Txn.Prepare_Outcome :=
        Txn.Prepare (Without_Utf8, Envl, Plan);
   begin
      Assert (Ser.Requires_Smtputf8 (Plan), "plan requires smtputf8");
      Assert (Txn.Is_Success (PO_Ok), "prepare ok when SMTPUTF8 advertised");
      Assert (Txn.Requires_Smtputf8 (Txn.Value (PO_Ok)), "SMTPUTF8 recorded");
      Assert (not Txn.Is_Success (PO_Fail),
              "prepare fails when SMTPUTF8 required but unadvertised");
      Assert (Errors.Kind (Txn.Error (PO_Fail)) = Errors.Not_Supported,
              "failure is Not_Supported");
   end Test_Prepare_Smtputf8;

   ---------------------------------------------------------------------------
   --  SMTP-PREP-003: BINARYMIME => BDAT (TXN-005); unsupported => failure
   ---------------------------------------------------------------------------

   procedure Test_Prepare_Binarymime (T : in out Fixture) is
      pragma Unreferenced (T);
      Plan : constant Ser.Serialization_Plan := Binary_Plan;
      Envl : constant Env.Envelope := Make_Envelope (1);
      With_Chunking : constant Cap.Capability_Set :=
        Make_Caps (Ehlo_Reply (Chunking => True));
      Plain         : constant Cap.Capability_Set :=
        Make_Caps (Ehlo_Reply (Chunking => False));
      PO_Ok   : constant Txn.Prepare_Outcome :=
        Txn.Prepare (With_Chunking, Envl, Plan);
      PO_Fail : constant Txn.Prepare_Outcome := Txn.Prepare (Plain, Envl, Plan);
   begin
      Assert (Ser.Requires_Binarymime (Plan), "plan requires binarymime");
      Assert (Txn.Is_Success (PO_Ok), "prepare ok with CHUNKING+BINARYMIME");
      Assert (Txn.Uses_Bdat (Txn.Value (PO_Ok)), "BDAT framing chosen (TXN-005)");
      Assert (Txn.Body_Kind (Txn.Value (PO_Ok)) = Txn.Body_Binarymime,
              "BODY=BINARYMIME");
      Assert (not Txn.Is_Success (PO_Fail),
              "prepare fails without CHUNKING/BINARYMIME");
   end Test_Prepare_Binarymime;

   ---------------------------------------------------------------------------
   --  SMTP-PREP-004: generation-invalidation -- a stale prepared transaction is
   --  rejected before any wire write
   ---------------------------------------------------------------------------

   procedure Test_Generation_Invalidation (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      S    : Sess.Session;
      Plan : constant Ser.Serialization_Plan := Text_Plan;
      Envl : constant Env.Envelope := Make_Envelope (1);
      --  Prepared against a DIFFERENT (future) generation than the session's.
      Stale_Caps : constant Cap.Capability_Set :=
        Make_Caps (Ehlo_Reply, Gen => 2);
      PO   : constant Txn.Prepare_Outcome := Txn.Prepare (Stale_Caps, Envl, Plan);
      Body_Bytes : aliased constant Octet_Array := Bytes ("hello" & CRLF);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR   : Txn.Transaction_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"));
   begin
      Open_Session (C, Rslv, Cnr, S, Script);
      Assert (Txn.Is_Success (PO), "prepare ok");
      Assert (not Txn.Is_Valid_For (Txn.Value (PO), Sess.Capabilities (S)),
              "prepared txn is stale for the live capabilities");

      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);
      Assert (not Txn.Is_Success (TR), "stale prepared transaction is rejected");
      Assert (Errors.Kind (Txn.Error (TR)) = Errors.Conflict,
              "rejection is a conflict");
      Assert (SS.Transaction_Count (C) = 0, "no content sent");
      --  No MAIL was written: the MAIL step is still pending.
      Assert (SS.Steps_Remaining (C) = 1, "no wire write for a stale txn");
      Assert (Txn.Confidence (TR) /= Txn.Outcome_Accepted, "never accepted");
   end Test_Generation_Invalidation;

   ---------------------------------------------------------------------------
   --  RCPT-001 / SMTP-DATA-001: MAIL + RCPT + DATA happy path -> 250
   ---------------------------------------------------------------------------

   procedure Test_Happy_Path_Data (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      S    : Sess.Session;
      Plan : constant Ser.Serialization_Plan := Text_Plan;
      Envl : constant Env.Envelope := Make_Envelope (1);
      Raw  : constant String :=
        "Subject: Hi" & CRLF & CRLF & "Hello world" & CRLF
        & ".dot-leading line" & CRLF;
      Body_Bytes : aliased constant Octet_Array := Bytes (Raw);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR   : Txn.Transaction_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "2.1.0 ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "2.1.5 ok"))
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "go"),
                      SS.Line (250, "2.0.0 accepted"));
      PO : constant Txn.Prepare_Outcome := Txn.Prepare (Make_Caps (Ehlo_Reply),
                                                        Envl, Plan);
   begin
      Open_Session (C, Rslv, Cnr, S, Script);
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      Assert (Txn.Is_Success (TR), "transaction runs");
      Assert (Txn.Recipient_Result_Count (TR) = 1, "one recipient result");
      Assert (Txn.Recipient_Outcome (TR, 1).Status = Txn.Accepted,
              "recipient accepted");
      Assert (Txn.Accepted_Count (TR) = 1, "one accepted");
      Assert (Txn.Content_Sent (TR), "content sent");
      Assert (Txn.Confidence (TR) = Txn.Outcome_Accepted, "Accepted (250 final)");
      Assert (Txn.Boundary (TR) = Txn.Boundary_Final_Reply_Complete,
              "final reply boundary reached");
      Assert (not Txn.Advises_Reconnect (TR), "session remains reusable");
      Assert (SS.Transaction_Count (C) = 1, "one DATA transaction completed");
      --  The dot-stuffed body round-trips: the server's dot-unstuffed capture
      --  equals the original raw message.
      Assert (SS.Data_Body (C) = Raw, "dot-stuffing round-trips exactly");
   end Test_Happy_Path_Data;

   ---------------------------------------------------------------------------
   --  RCPT-002: partial acceptance -- Send_To_Accepted proceeds to DATA
   ---------------------------------------------------------------------------

   procedure Test_Partial_Send_To_Accepted (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      S    : Sess.Session;
      Plan : constant Ser.Serialization_Plan := Text_Plan;
      Envl : constant Env.Envelope := Make_Envelope (2);
      Body_Bytes : aliased constant Octet_Array := Bytes ("Body" & CRLF);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR   : Txn.Transaction_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "2.1.5 ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"),
                         SS.Line (550, "5.1.1 no such user"))
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "go"),
                      SS.Line (250, "accepted"));
      PO : constant Txn.Prepare_Outcome :=
        Txn.Prepare (Make_Caps (Ehlo_Reply), Envl, Plan);
   begin
      Open_Session (C, Rslv, Cnr, S, Script);
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      Assert (Txn.Recipient_Result_Count (TR) = 2, "two recipient results");
      Assert (Txn.Recipient_Outcome (TR, 1).Status = Txn.Accepted,
              "recipient 1 accepted");
      Assert (Txn.Recipient_Outcome (TR, 2).Status = Txn.Perm_Rejected,
              "recipient 2 permanently rejected");
      Assert (Txn.Recipient_Outcome (TR, 2).Reply_Code = 550, "code 550 carried");
      Assert (Txn.Content_Sent (TR), "content sent to the accepted recipient");
      Assert (Txn.Confidence (TR) = Txn.Outcome_Accepted, "delivery accepted");
   end Test_Partial_Send_To_Accepted;

   ---------------------------------------------------------------------------
   --  RCPT-003: Require_All aborts before DATA on any rejection
   ---------------------------------------------------------------------------

   procedure Test_Require_All_Aborts (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      S    : Sess.Session;
      Plan : constant Ser.Serialization_Plan := Text_Plan;
      Envl : constant Env.Envelope := Make_Envelope (2);
      Body_Bytes : aliased constant Octet_Array := Bytes ("Body" & CRLF);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR   : Txn.Transaction_Result;
      Policy : constant Txn.Transaction_Policy :=
        (Txn.Default_Policy with delta Recipients => Txn.Require_All);
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (550, "denied"))
        & SS.On_Command (SS.Prefix ("RSET"), SS.Line (250, "flushed"));
      PO : constant Txn.Prepare_Outcome :=
        Txn.Prepare (Make_Caps (Ehlo_Reply), Envl, Plan, Policy);
   begin
      Open_Session (C, Rslv, Cnr, S, Script);
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      Assert (Txn.Recipient_Outcome (TR, 1).Status = Txn.Accepted,
              "recipient 1 accepted (result preserved)");
      Assert (Txn.Recipient_Outcome (TR, 2).Status = Txn.Perm_Rejected,
              "recipient 2 rejected");
      Assert (not Txn.Content_Sent (TR), "no content under Require_All (TXN-001)");
      Assert (Txn.Confidence (TR) /= Txn.Outcome_Accepted, "not accepted");
      Assert (SS.Transaction_Count (C) = 0, "no DATA transaction");
      Assert (not Txn.Advises_Reconnect (TR), "clean RSET keeps the session");
   end Test_Require_All_Aborts;

   ---------------------------------------------------------------------------
   --  RCPT-004 / TXN-002: no recipient accepted => no content
   ---------------------------------------------------------------------------

   procedure Test_No_Recipient_No_Content (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      S    : Sess.Session;
      Plan : constant Ser.Serialization_Plan := Text_Plan;
      Envl : constant Env.Envelope := Make_Envelope (1);
      Body_Bytes : aliased constant Octet_Array := Bytes ("Body" & CRLF);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR   : Txn.Transaction_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (550, "denied"))
        & SS.On_Command (SS.Prefix ("RSET"), SS.Line (250, "flushed"));
      PO : constant Txn.Prepare_Outcome :=
        Txn.Prepare (Make_Caps (Ehlo_Reply), Envl, Plan);
   begin
      Open_Session (C, Rslv, Cnr, S, Script);
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      Assert (Txn.Recipient_Outcome (TR, 1).Status = Txn.Perm_Rejected,
              "sole recipient rejected");
      Assert (Txn.Accepted_Count (TR) = 0, "no accepted recipient");
      Assert (not Txn.Content_Sent (TR), "no content sent (TXN-002)");
      Assert (Txn.Confidence (TR) /= Txn.Outcome_Accepted, "not accepted");
      Assert (SS.Transaction_Count (C) = 0, "no DATA transaction");
   end Test_No_Recipient_No_Content;

   ---------------------------------------------------------------------------
   --  SMTP-PIPE-001: pipelined MAIL + RCPT, replies mapped in order (SMTP-002)
   ---------------------------------------------------------------------------

   procedure Test_Pipelining_Ordered (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      S    : Sess.Session;
      Plan : constant Ser.Serialization_Plan := Text_Plan;
      Envl : constant Env.Envelope := Make_Envelope (3);
      Body_Bytes : aliased constant Octet_Array := Bytes ("Body" & CRLF);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR   : Txn.Transaction_Result;
      Ehlo : constant String := Ehlo_Reply (Pipelining => True);
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "r1"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (550, "r2 denied"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "r3"))
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "go"),
                      SS.Line (250, "accepted"));
      PO : constant Txn.Prepare_Outcome := Txn.Prepare (Make_Caps (Ehlo),
                                                        Envl, Plan);
   begin
      Open_Session (C, Rslv, Cnr, S, Script);
      Assert (Txn.Uses_Pipelining (Txn.Value (PO)), "pipelining prepared");
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      --  Replies mapped positionally to the ordered ledger.
      Assert (Txn.Recipient_Outcome (TR, 1).Status = Txn.Accepted, "r1 accepted");
      Assert (Txn.Recipient_Outcome (TR, 2).Status = Txn.Perm_Rejected,
              "r2 rejected");
      Assert (Txn.Recipient_Outcome (TR, 3).Status = Txn.Accepted, "r3 accepted");
      Assert (Txn.Content_Sent (TR), "content sent (>=1 accepted)");
      Assert (Txn.Confidence (TR) = Txn.Outcome_Accepted, "accepted");
   end Test_Pipelining_Ordered;

   ---------------------------------------------------------------------------
   --  SMTP-PIPE-002: mid-batch reply loss preserves earlier outcomes (SMTP-002)
   ---------------------------------------------------------------------------

   procedure Test_Pipelining_Partial_Loss (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      S    : Sess.Session;
      Plan : constant Ser.Serialization_Plan := Text_Plan;
      Envl : constant Env.Envelope := Make_Envelope (3);
      Body_Bytes : aliased constant Octet_Array := Bytes ("Body" & CRLF);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR   : Txn.Transaction_Result;
      Ehlo : constant String := Ehlo_Reply (Pipelining => True);
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        --  The peer answers MAIL and RCPT1, then drops the connection: RCPT2 and
        --  RCPT3 (already pipelined) get no reply.
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "r1"),
                         Then_Close => True);
      PO : constant Txn.Prepare_Outcome := Txn.Prepare (Make_Caps (Ehlo),
                                                        Envl, Plan);
   begin
      Open_Session (C, Rslv, Cnr, S, Script);
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      --  Earlier outcomes stand; the rest are unknown / not-attempted.
      Assert (Txn.Recipient_Outcome (TR, 1).Status = Txn.Accepted,
              "r1 outcome preserved after the loss");
      Assert (Txn.Recipient_Outcome (TR, 2).Status = Txn.Unknown,
              "r2 (the lost reply) is unknown");
      Assert (Txn.Recipient_Outcome (TR, 3).Status = Txn.Not_Attempted,
              "r3 is not-attempted");
      Assert (not Txn.Content_Sent (TR), "no content after a mid-batch loss");
      Assert (Txn.Advises_Reconnect (TR), "a desynchronized session reconnects");
      Assert (Txn.Confidence (TR) /= Txn.Outcome_Accepted, "never accepted");
   end Test_Pipelining_Partial_Loss;

   ---------------------------------------------------------------------------
   --  BDAT-001: BDAT of a binary body -> accepted
   ---------------------------------------------------------------------------

   procedure Test_Bdat_Binary (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      S    : Sess.Session;
      Plan : constant Ser.Serialization_Plan := Binary_Plan;
      Envl : constant Env.Envelope := Make_Envelope (1);
      Payload : constant String :=
        Character'Val (0) & Character'Val (255) & "bin." & Character'Val (13);
      Body_Bytes : aliased constant Octet_Array := Bytes (Payload);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR   : Txn.Transaction_Result;
      Ehlo : constant String := Ehlo_Reply (Chunking => True);
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Bdat (SS.Prefix ("BDAT"), SS.Line (250, "2.0.0 chunk ok"));
      PO : constant Txn.Prepare_Outcome := Txn.Prepare (Make_Caps (Ehlo),
                                                        Envl, Plan);
   begin
      Open_Session (C, Rslv, Cnr, S, Script);
      Assert (Txn.Uses_Bdat (Txn.Value (PO)), "BDAT prepared");
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      Assert (Txn.Content_Sent (TR), "BDAT content sent");
      Assert (Txn.Confidence (TR) = Txn.Outcome_Accepted, "chunk accepted");
      Assert (SS.Bdat_Payload (C) = Payload, "binary payload framed exactly");
   end Test_Bdat_Binary;

   ---------------------------------------------------------------------------
   --  SUBMIT-UNKNOWN-001: close AFTER the DATA terminator, before 250 => Unknown
   ---------------------------------------------------------------------------

   procedure Test_Unknown_After_Terminator (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      S    : Sess.Session;
      Plan : constant Ser.Serialization_Plan := Text_Plan;
      Envl : constant Env.Envelope := Make_Envelope (1);
      Body_Bytes : aliased constant Octet_Array := Bytes ("Body" & CRLF);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR   : Txn.Transaction_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        --  Accept the body but close before the final reply (final-reply loss).
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "go"), "",
                      Then_Close => True);
      PO : constant Txn.Prepare_Outcome :=
        Txn.Prepare (Make_Caps (Ehlo_Reply), Envl, Plan);
   begin
      Open_Session (C, Rslv, Cnr, S, Script);
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      Assert (Txn.Content_Sent (TR), "content (with terminator) was sent");
      Assert (Txn.Boundary (TR) = Txn.Boundary_Terminator_Complete,
              "the terminator was fully written");
      Assert (Txn.Confidence (TR) = Txn.Outcome_Unknown,
              "SUBMIT-UNKNOWN-001: acceptance is Unknown");
      --  TXN-004: Unknown is never Accepted nor Not_Accepted.
      Assert (Txn.Confidence (TR) /= Txn.Outcome_Accepted, "not Accepted");
      Assert (Txn.Confidence (TR) /= Txn.Outcome_Not_Accepted_Transient
              and then Txn.Confidence (TR) /= Txn.Outcome_Not_Accepted_Permanent,
              "not Not_Accepted");
      Assert (Txn.Advises_Reconnect (TR), "an Unknown outcome forces a reconnect");
   end Test_Unknown_After_Terminator;

   ---------------------------------------------------------------------------
   --  SUBMIT-UNKNOWN-002: failure BEFORE the terminator => Not_Accepted (safe)
   ---------------------------------------------------------------------------

   procedure Test_Not_Accepted_Before_Terminator (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      S    : Sess.Session;
      Plan : constant Ser.Serialization_Plan := Text_Plan;
      Envl : constant Env.Envelope := Make_Envelope (1);
      Body_Bytes : aliased constant Octet_Array := Bytes ("some body content");
      Source : Failing_Source (Body_Bytes'Access, Fail_After => 4);
      TR   : Txn.Transaction_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "go"),
                      SS.Line (250, "accepted"));
      PO : constant Txn.Prepare_Outcome :=
        Txn.Prepare (Make_Caps (Ehlo_Reply), Envl, Plan);
   begin
      Open_Session (C, Rslv, Cnr, S, Script);
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      Assert (Txn.Boundary (TR) /= Txn.Boundary_Terminator_Complete,
              "the terminator was NOT completed");
      Assert (Txn.Confidence (TR) = Txn.Outcome_Not_Accepted_Transient,
              "a pre-terminator failure is definitely Not_Accepted (safe)");
      Assert (Txn.Confidence (TR) /= Txn.Outcome_Unknown, "not Unknown");
      Assert (Txn.Advises_Reconnect (TR), "the desynchronized session reconnects");
   end Test_Not_Accepted_Before_Terminator;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-002: negative final replies -> transient / permanent
   ---------------------------------------------------------------------------

   procedure Run_Final_Reply
     (Final_Line : String; Expect : Txn.Delivery_Outcome)
   is
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      S    : Sess.Session;
      Plan : constant Ser.Serialization_Plan := Text_Plan;
      Envl : constant Env.Envelope := Make_Envelope (1);
      Body_Bytes : aliased constant Octet_Array := Bytes ("Body" & CRLF);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR   : Txn.Transaction_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "go"), Final_Line);
      PO : constant Txn.Prepare_Outcome :=
        Txn.Prepare (Make_Caps (Ehlo_Reply), Envl, Plan);
   begin
      Open_Session (C, Rslv, Cnr, S, Script);
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);
      Assert (Txn.Content_Sent (TR), "content sent");
      Assert (Txn.Confidence (TR) = Expect, "final reply classified as expected");
   end Run_Final_Reply;

   procedure Test_Final_Negative (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Run_Final_Reply
        (SS.Line (451, "4.3.0 try later"), Txn.Outcome_Not_Accepted_Transient);
      Run_Final_Reply
        (SS.Line (550, "5.2.2 mailbox full"), Txn.Outcome_Not_Accepted_Permanent);
   end Test_Final_Negative;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("SMTP-PREP-001: SIZE + BODY=8BITMIME computed",
         Test_Prepare_Size_Body'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-PREP-002: SMTPUTF8 required + unsupported fails",
         Test_Prepare_Smtputf8'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-PREP-003: BINARYMIME => BDAT (TXN-005)",
         Test_Prepare_Binarymime'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-PREP-004: stale generation rejected, no wire",
         Test_Generation_Invalidation'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-DATA-001/RCPT-001: MAIL+RCPT+DATA happy path",
         Test_Happy_Path_Data'Access));
      Suite.Add_Test
        (Caller.Create ("RCPT-002: partial acceptance, Send_To_Accepted",
         Test_Partial_Send_To_Accepted'Access));
      Suite.Add_Test
        (Caller.Create ("RCPT-003: Require_All aborts before content",
         Test_Require_All_Aborts'Access));
      Suite.Add_Test
        (Caller.Create ("RCPT-004/TXN-002: no accepted recipient => no content",
         Test_No_Recipient_No_Content'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-PIPE-001: pipelined replies mapped in order",
         Test_Pipelining_Ordered'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-PIPE-002: mid-batch loss preserves outcomes",
         Test_Pipelining_Partial_Loss'Access));
      Suite.Add_Test
        (Caller.Create ("BDAT-001: BDAT of a binary body",
         Test_Bdat_Binary'Access));
      Suite.Add_Test
        (Caller.Create ("SUBMIT-UNKNOWN-001: close after terminator => Unknown",
         Test_Unknown_After_Terminator'Access));
      Suite.Add_Test
        (Caller.Create ("SUBMIT-UNKNOWN-002: fail before terminator => not-acc",
         Test_Not_Accepted_Before_Terminator'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-DATA-002: negative final => transient/permanent",
         Test_Final_Negative'Access));
   end Add_Tests;

end Transaction_Tests;
