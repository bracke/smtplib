--  Diagnostics_Wiring_Tests -- implementation.
with AUnit.Assertions;      use AUnit.Assertions;
with AUnit.Test_Caller;

with Ada.Strings.Fixed;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;

with Smtplib;               use Smtplib;
with Smtplib.Addresses;
with Smtplib.Backends;
with Smtplib.Backends.Default_Random;
with Smtplib.Configuration;
with Smtplib.Diagnostics;
with Smtplib.Envelopes;
with Smtplib.Extensions;
with Smtplib.Headers;
with Smtplib.Messages;
with Smtplib.Mime;
with Smtplib.Message_Sources;
with Smtplib.Message_Sources.Memory;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Connectors;
with Smtplib.Network.Resolution;
with Smtplib.Results;
with Smtplib.Serialization;
with Smtplib.Submission;

with Scripted_Servers;
with Tls_Doubles;

package body Diagnostics_Wiring_Tests is

   package A renames Smtplib.Addresses;
   package Bk renames Smtplib.Backends;
   package DR renames Smtplib.Backends.Default_Random;
   package Cfg renames Smtplib.Configuration;
   package Diag renames Smtplib.Diagnostics;
   package Env renames Smtplib.Envelopes;
   package Ext renames Smtplib.Extensions;
   package H renames Smtplib.Headers;
   package M renames Smtplib.Messages;
   package MIME renames Smtplib.Mime;
   package Mem renames Smtplib.Message_Sources.Memory;
   package Net renames Smtplib.Network;
   package Clk renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Connectors renames Smtplib.Network.Connectors;
   package Res renames Smtplib.Network.Resolution;
   package R renames Smtplib.Results;
   package Ser renames Smtplib.Serialization;
   package Sub renames Smtplib.Submission;

   package SS renames Scripted_Servers;
   package TD renames Tls_Doubles;

   use type SS.Script;
   use type Sub.Submission_Outcome;
   use type Diag.Event_Kind;
   use type R.Warning_Kind;
   use type Ext.Progress_Phase;
   use type Conns.Connection_Reference;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   Test_RNG : aliased DR.Os_Random_Source := DR.Make;

   --  Distinctive strings placed into the message so a leak into any diagnostic
   --  field is unmistakable (DIAG-002). None of these must ever appear in an
   --  emitted event under the default Metadata_Minimal mode.
   Secret_Subject : constant String := "TOPSECRETSUBJECTX";
   Secret_Body    : constant String := "TOPSECRETBODYX";
   Secret_Rcpt    : constant String := "victimx@secret.example";
   Secret_Sender  : constant String := "senderx@secret.example";

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   ---------------------------------------------------------------------------
   --  Recording + throwing sinks
   ---------------------------------------------------------------------------

   Max_Rec : constant := 128;
   type Kind_Array is array (1 .. Max_Rec) of Diag.Event_Kind;

   type Recording_Sink is limited new Ext.Diagnostic_Sink with record
      Count : Natural := 0;
      Kinds : Kind_Array := [others => Diag.Failure_Observed];
      Blob  : Unbounded_String := Null_Unbounded_String;
   end record;
   overriding procedure Emit
     (S : in out Recording_Sink; Event : Diag.Event);

   overriding procedure Emit
     (S : in out Recording_Sink; Event : Diag.Event) is
   begin
      S.Count := S.Count + 1;
      if S.Count <= Max_Rec then
         S.Kinds (S.Count) := Diag.Kind (Event);
      end if;
      for I in 1 .. Diag.Field_Count (Event) loop
         Append (S.Blob, Diag.Field_Value (Event, I));
         Append (S.Blob, "|");
      end loop;
   end Emit;

   function Has_Kind (S : Recording_Sink; K : Diag.Event_Kind) return Boolean is
   begin
      for I in 1 .. Natural'Min (S.Count, Max_Rec) loop
         if S.Kinds (I) = K then
            return True;
         end if;
      end loop;
      return False;
   end Has_Kind;

   function Blob_Contains (S : Recording_Sink; Needle : String) return Boolean is
     (Ada.Strings.Fixed.Index (To_String (S.Blob), Needle) /= 0);

   type Throwing_Sink is limited new Ext.Diagnostic_Sink with record
      Count : Natural := 0;
   end record;
   overriding procedure Emit
     (S : in out Throwing_Sink; Event : Diag.Event);
   overriding procedure Emit
     (S : in out Throwing_Sink; Event : Diag.Event) is
      pragma Unreferenced (Event);
   begin
      S.Count := S.Count + 1;
      raise Program_Error with "sink failure";
   end Emit;

   ---------------------------------------------------------------------------
   --  Recording + throwing progress sinks
   ---------------------------------------------------------------------------

   type Recording_Progress is limited new Ext.Progress_Sink with record
      Count       : Natural := 0;
      Saw_Connect : Boolean := False;
      Saw_Done    : Boolean := False;
   end record;
   overriding procedure Report
     (S : in out Recording_Progress; Update : Ext.Progress_Update);
   overriding procedure Report
     (S : in out Recording_Progress; Update : Ext.Progress_Update) is
   begin
      S.Count := S.Count + 1;
      if Update.Phase = Ext.Progress_Connecting then
         S.Saw_Connect := True;
      elsif Update.Phase = Ext.Progress_Completed then
         S.Saw_Done := True;
      end if;
   end Report;

   type Throwing_Progress is limited new Ext.Progress_Sink with record
      Count : Natural := 0;
   end record;
   overriding procedure Report
     (S : in out Throwing_Progress; Update : Ext.Progress_Update);
   overriding procedure Report
     (S : in out Throwing_Progress; Update : Ext.Progress_Update) is
      pragma Unreferenced (Update);
   begin
      S.Count := S.Count + 1;
      raise Program_Error with "progress failure";
   end Report;

   ---------------------------------------------------------------------------
   --  Message + envelope with distinctive secret strings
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

   type Counting_Ids is new M.Message_Id_Provider with null record;
   overriding procedure Next_Message_Id
     (Provider : in out Counting_Ids; Value : out H.Message_Id);
   overriding procedure Next_Message_Id
     (Provider : in out Counting_Ids; Value : out H.Message_Id) is
      pragma Unreferenced (Provider);
   begin
      Value := H.Value (H.Make_Message_Id ("m", "test.example"));
   end Next_Message_Id;

   type Seq_Boundaries is new M.Boundary_Provider with null record;
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter);
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter) is
      pragma Unreferenced (Provider);
   begin
      Value := M.Make_Boundary ("b0");
   end Next_Boundary;

   function Hmbox (S : String) return A.Header_Mailbox is
     (A.Value (A.Parse_Header_Mailbox (S)));

   --  A plan for a small message whose subject and body carry the distinctive
   --  secret markers.
   function Secret_Plan return Ser.Serialization_Plan is
      Body_Bytes : aliased constant Octet_Array := Bytes (Secret_Body);
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Tree  : constant MIME.Build_Result :=
        MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access);
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock :=
        (D => H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
      PO    : Ser.Plan_Outcome;
      Bo    : M.Build_Outcome;
   begin
      Assert (MIME.Is_Success (Tree), "tree ok");
      B.Set_From
        (H.Append (H.Empty_Mailbox_List, Hmbox (Secret_Sender)));
      M.Add_To (B, A.From_Mailbox (Hmbox (Secret_Rcpt)), Bo);
      M.Set_Subject (B, H.Value (H.Make_Semantic_Text (Secret_Subject)));
      M.Set_Date (B, H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      M.Set_Message_Id (B, H.Value (H.Make_Message_Id ("fixed", "example.com")));
      M.Set_Mime_Root (B, MIME.Value (Tree));
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      PO := Ser.Plan (Msg);
      Assert (Ser.Is_Success (PO), "plan ok");
      return Ser.Value (PO);
   end Secret_Plan;

   function Rpath (S : String) return A.Reverse_Path is
     (A.Value (A.Parse_Reverse_Path (S)));
   function Fpath (S : String) return A.Forward_Path is
     (A.Value (A.Parse_Forward_Path (S)));

   function Secret_Envelope return Env.Envelope is
      E  : constant Env.Envelope :=
        Env.Create_Envelope (Rpath ("<" & Secret_Sender & ">"));
      AR : constant Env.Add_Result :=
        Env.Add_Recipient (E, Fpath ("<" & Secret_Rcpt & ">"));
   begin
      Assert (Env.Is_Success (AR), "add recipient");
      return Env.Value (AR);
   end Secret_Envelope;

   ---------------------------------------------------------------------------
   --  Scripted transport doubles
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
      Addresses := Res.Append (Addresses, Net.Make_IPv4_Address (127, 0, 0, 1, 25));
      Status := Res.Resolved;
   end Resolve;

   type Seq_Connector is limited new Connectors.Connector with record
      Ref  : Conns.Connection_Reference := null;
      Used : Boolean := False;
   end record;
   overriding procedure Connect
     (This          : in out Seq_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status);
   overriding procedure Connect
     (This          : in out Seq_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status)
   is
      pragma Unreferenced (Target, Endpoint_Info, Context);
   begin
      if not This.Used and then This.Ref /= null then
         This.Used := True;
         Conn   := This.Ref;
         Status := Connectors.Connected;
      else
         Conn   := null;
         Status := Connectors.Connect_Failed;
      end if;
   end Connect;

   function Ehlo_Reply return String is
     (SS.Cont (250, "mail.example.com Hello")
      & SS.Line (250, "SIZE 1000000"));

   function Success_Script return SS.Script is
     (SS.Empty_Script
      & SS.Speak (SS.Line (220, "mail.example.com ready"))
      & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
      & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "2.1.0 ok"))
      & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "2.1.5 ok"))
      & SS.On_Data
          (SS.Prefix ("DATA"), SS.Line (354, "go"),
           SS.Line (250, "2.0.0 accepted"))
      & SS.On_Command (SS.Prefix ("QUIT"), SS.Line (221, "bye")));

   --  A relay configuration wired to the scripted transport with optional
   --  diagnostic and progress sinks attached to the runtime.
   function Sink_Config
     (Rslv : access Res.Resolver'Class;
      Cnr  : access Connectors.Connector'Class;
      Dg   : access Ext.Diagnostic_Sink'Class := null;
      Pg   : access Ext.Progress_Sink'Class := null)
      return Cfg.Client_Configuration
   is
      B : Cfg.Configuration_Builder :=
        Cfg.Unauthenticated_Relay
          ("mail.example.com", "client.example", 25, Net.Plaintext,
           Cfg.Acknowledge_Unauthenticated_Relay);
      RT : constant Cfg.Client_Runtime :=
        Cfg.Make_Runtime
          (Resolver     => Rslv,
           Connector    => Cnr,
           Random       => Test_RNG'Access,
           Capabilities => Bk.No_Capabilities,
           Diagnostics  => Dg,
           Progress     => Pg);
      CR : Cfg.Configuration_Result;
   begin
      Cfg.Set_Runtime (B, RT);
      Cfg.Set_Retry (B, Cfg.No_Retry);
      CR := Cfg.Finalize (B);
      Assert (Cfg.Is_Success (CR), "sink config finalizes");
      return Cfg.Value (CR);
   end Sink_Config;

   function Has_Disabled_Warning (Result : Sub.Submission_Result) return Boolean is
      L : constant R.Warning_List := Sub.Warnings (Result);
   begin
      for I in 1 .. R.Length (L) loop
         if R.Kind (R.Element (L, I)) = R.Diagnostic_Callback_Disabled then
            return True;
         end if;
      end loop;
      return False;
   end Has_Disabled_Warning;

   ---------------------------------------------------------------------------
   --  DIAG-EMIT: the lifecycle is observable through the sink
   ---------------------------------------------------------------------------

   procedure Test_Diag_Lifecycle_Emitted (T : in out Fixture) is
      pragma Unreferenced (T);
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Sink : aliased Recording_Sink;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Body_Bytes : aliased constant Octet_Array :=
        Bytes ("From: a@b" & CRLF & "To: c@d" & CRLF & CRLF & "x");
      Source : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Secret_Plan;
      Envl   : constant Env.Envelope := Secret_Envelope;
   begin
      SS.Open (C1, Success_Script);
      Cnr.Ref := TD.As_Reference (C1'Access);
      Sub.Submit
        (Sink_Config (Rslv'Access, Cnr'Access, Sink'Access), Envl, Plan,
         Source, Ctx, Result);
      Assert (Sub.Is_Success (Result), "the submission succeeded");
      Assert (Sink.Count > 0, "diagnostic events were emitted");
      Assert (Has_Kind (Sink, Diag.Session_Opened),
              "a Session_Opened event was emitted");
      Assert (Has_Kind (Sink, Diag.Greeting_Received),
              "a Greeting_Received event was emitted");
      Assert (Has_Kind (Sink, Diag.Capabilities_Negotiated),
              "a Capabilities_Negotiated event was emitted");
      Assert (Has_Kind (Sink, Diag.Transaction_Completed),
              "a Transaction_Completed event was emitted");
   end Test_Diag_Lifecycle_Emitted;

   ---------------------------------------------------------------------------
   --  DIAG-002: no secret / body / address / subject reaches the sink
   ---------------------------------------------------------------------------

   procedure Test_Diag_Privacy_No_Secrets (T : in out Fixture) is
      pragma Unreferenced (T);
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Sink : aliased Recording_Sink;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Body_Bytes : aliased constant Octet_Array := Bytes ("x");
      Source : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Secret_Plan;
      Envl   : constant Env.Envelope := Secret_Envelope;
   begin
      SS.Open (C1, Success_Script);
      Cnr.Ref := TD.As_Reference (C1'Access);
      Sub.Submit
        (Sink_Config (Rslv'Access, Cnr'Access, Sink'Access), Envl, Plan,
         Source, Ctx, Result);
      Assert (Sink.Count > 0, "events were recorded to scan");
      Assert (not Blob_Contains (Sink, Secret_Subject),
              "no event field carries the subject (DIAG-002)");
      Assert (not Blob_Contains (Sink, Secret_Body),
              "no event field carries the message body (DIAG-002)");
      Assert (not Blob_Contains (Sink, Secret_Rcpt),
              "no event field carries a full recipient address (DIAG-002)");
      Assert (not Blob_Contains (Sink, Secret_Sender),
              "no event field carries a full sender address (DIAG-002)");
   end Test_Diag_Privacy_No_Secrets;

   ---------------------------------------------------------------------------
   --  DIAG-001: a throwing diagnostic sink is contained
   ---------------------------------------------------------------------------

   procedure Test_Diag_Throwing_Contained (T : in out Fixture) is
      pragma Unreferenced (T);
      C1   : aliased SS.Scripted_Connection;
      C2   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr1 : aliased Seq_Connector;
      Cnr2 : aliased Seq_Connector;
      Sink : aliased Throwing_Sink;
      Ctx  : Clk.Operation_Context;
      R_Plain, R_Throw : Sub.Submission_Result;
      Body_Bytes : aliased constant Octet_Array := Bytes ("x");
      S_Plain : Mem.Memory_Source (Body_Bytes'Access);
      S_Throw : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Secret_Plan;
      Envl   : constant Env.Envelope := Secret_Envelope;
   begin
      --  Baseline: no sink.
      SS.Open (C1, Success_Script);
      Cnr1.Ref := TD.As_Reference (C1'Access);
      Sub.Submit
        (Sink_Config (Rslv'Access, Cnr1'Access), Envl, Plan, S_Plain, Ctx,
         R_Plain);

      --  Same submission, throwing sink.
      SS.Open (C2, Success_Script);
      Cnr2.Ref := TD.As_Reference (C2'Access);
      Sub.Submit
        (Sink_Config (Rslv'Access, Cnr2'Access, Sink'Access), Envl, Plan,
         S_Throw, Ctx, R_Throw);

      Assert (Sub.Is_Success (R_Throw),
              "the submission still succeeds despite the throwing sink");
      Assert (Sub.Outcome (R_Throw) = Sub.Outcome (R_Plain),
              "the outcome is identical to the no-sink baseline (DIAG-001)");
      Assert (Sub.Confidence (R_Throw) = Sub.Confidence (R_Plain),
              "the delivery confidence is unchanged (DIAG-001)");
      Assert (Sink.Count = 1,
              "the sink was called once then DISABLED for the operation");
      Assert (Has_Disabled_Warning (R_Throw),
              "a Diagnostic_Callback_Disabled warning is recorded");
   end Test_Diag_Throwing_Contained;

   ---------------------------------------------------------------------------
   --  PROG: progress updates are reported
   ---------------------------------------------------------------------------

   procedure Test_Progress_Emitted (T : in out Fixture) is
      pragma Unreferenced (T);
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Prog : aliased Recording_Progress;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Body_Bytes : aliased constant Octet_Array := Bytes ("x");
      Source : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Secret_Plan;
      Envl   : constant Env.Envelope := Secret_Envelope;
   begin
      SS.Open (C1, Success_Script);
      Cnr.Ref := TD.As_Reference (C1'Access);
      Sub.Submit
        (Sink_Config (Rslv'Access, Cnr'Access, null, Prog'Access), Envl, Plan,
         Source, Ctx, Result);
      Assert (Sub.Is_Success (Result), "the submission succeeded");
      Assert (Prog.Count > 0, "progress updates were reported");
      Assert (Prog.Saw_Connect, "a connecting-phase update was reported");
      Assert (Prog.Saw_Done, "a completed-phase update was reported");
   end Test_Progress_Emitted;

   ---------------------------------------------------------------------------
   --  PROG: a throwing progress sink is contained
   ---------------------------------------------------------------------------

   procedure Test_Progress_Throwing_Contained (T : in out Fixture) is
      pragma Unreferenced (T);
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Prog : aliased Throwing_Progress;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Body_Bytes : aliased constant Octet_Array := Bytes ("x");
      Source : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Secret_Plan;
      Envl   : constant Env.Envelope := Secret_Envelope;
   begin
      SS.Open (C1, Success_Script);
      Cnr.Ref := TD.As_Reference (C1'Access);
      Sub.Submit
        (Sink_Config (Rslv'Access, Cnr'Access, null, Prog'Access), Envl, Plan,
         Source, Ctx, Result);
      Assert (Sub.Is_Success (Result),
              "the submission still succeeds despite the throwing progress sink");
      Assert (Prog.Count = 1,
              "the progress sink was called once then disabled");
      Assert (Has_Disabled_Warning (Result),
              "a Diagnostic_Callback_Disabled warning is recorded for progress");
   end Test_Progress_Throwing_Contained;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create
           ("DIAG-EMIT: the session + transaction lifecycle is observable",
            Test_Diag_Lifecycle_Emitted'Access));
      Suite.Add_Test
        (Caller.Create
           ("DIAG-002: no secret/body/address/subject reaches a sink",
            Test_Diag_Privacy_No_Secrets'Access));
      Suite.Add_Test
        (Caller.Create
           ("DIAG-001: a throwing diagnostic sink is contained",
            Test_Diag_Throwing_Contained'Access));
      Suite.Add_Test
        (Caller.Create
           ("PROG: progress updates are reported",
            Test_Progress_Emitted'Access));
      Suite.Add_Test
        (Caller.Create
           ("PROG: a throwing progress sink is contained",
            Test_Progress_Throwing_Contained'Access));
   end Add_Tests;

end Diagnostics_Wiring_Tests;
