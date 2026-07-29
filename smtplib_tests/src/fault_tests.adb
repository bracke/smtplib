with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Addresses;
with Smtplib.Envelopes;
with Smtplib.Errors;
with Smtplib.Headers;
with Smtplib.Message_Sources;
with Smtplib.Message_Sources.Memory;
with Smtplib.Messages;
with Smtplib.Mime;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Protocol;
with Smtplib.Serialization;
with Smtplib.Sessions;
with Smtplib.Transactions;

with Scripted_Servers;
with Stack_Support;
with Tls_Doubles;

package body Fault_Tests is

   use Smtplib;
   package A renames Smtplib.Addresses;
   package Env renames Smtplib.Envelopes;
   package Errors renames Smtplib.Errors;
   package H renames Smtplib.Headers;
   package Src renames Smtplib.Message_Sources;
   package Mem renames Smtplib.Message_Sources.Memory;
   package M renames Smtplib.Messages;
   package MIME renames Smtplib.Mime;
   package Net renames Smtplib.Network;
   package Clk renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Ser renames Smtplib.Serialization;
   package Sess renames Smtplib.Sessions;
   package Txn renames Smtplib.Transactions;
   package SS renames Scripted_Servers;
   package Sup renames Stack_Support;
   package TD renames Tls_Doubles;

   use type Txn.Delivery_Outcome;
   use type Sess.Open_Phase;
   use type SS.Script;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   function Rpath (S : String) return A.Reverse_Path is
     (A.Value (A.Parse_Reverse_Path (S)));
   function Fpath (S : String) return A.Forward_Path is
     (A.Value (A.Parse_Forward_Path (S)));

   function One_Recipient return Env.Envelope is
      E  : Env.Envelope := Env.Create_Envelope (Rpath ("<alice@example.com>"));
      AR : constant Env.Add_Result :=
        Env.Add_Recipient (E, Fpath ("<bob@example.com>"));
   begin
      E := Env.Value (AR);
      return E;
   end One_Recipient;

   ---------------------------------------------------------------------------
   --  A connection that injects a read / write / partial-write fault
   ---------------------------------------------------------------------------

   --  Optionally delivers a fixed greeting on reads, then fails as configured.
   type Faulty_Connection is limited new Conns.Connection with record
      Greet        : Octet_Array (1 .. 64) := [others => 0];
      Greet_Len    : Natural := 0;
      Cursor       : Natural := 0;
      Fail_Read    : Boolean := False;
      Read_Fault   : Conns.Read_Status := Conns.Read_Failed;
      Fail_Write   : Boolean := False;
      Partial      : Boolean := False;
      Write_Fault  : Conns.Write_Status := Conns.Write_Failed;
      Closed       : Boolean := False;
      Close_Count  : Natural := 0;
   end record;

   overriding procedure Read
     (Conn   : in out Faulty_Connection;
      Into   : out Octet_Array;
      Last   : out Natural;
      Result : out Conns.Read_Status);
   overriding procedure Write_All
     (Conn   : in out Faulty_Connection;
      Data   : Octet_Array;
      Result : out Conns.Write_Result);
   overriding procedure Close (Conn : in out Faulty_Connection);

   overriding procedure Read
     (Conn   : in out Faulty_Connection;
      Into   : out Octet_Array;
      Last   : out Natural;
      Result : out Conns.Read_Status) is
   begin
      Into := [others => 0];
      Last := Into'First - 1;
      if Conn.Cursor < Conn.Greet_Len then
         declare
            N : constant Natural :=
              Natural'Min (Into'Length, Conn.Greet_Len - Conn.Cursor);
         begin
            for I in 0 .. N - 1 loop
               Into (Into'First + I) := Conn.Greet (Conn.Cursor + 1 + I);
            end loop;
            Conn.Cursor := Conn.Cursor + N;
            Last := Into'First + N - 1;
            Result := Conns.Received;
         end;
      elsif Conn.Fail_Read then
         Result := Conn.Read_Fault;
      else
         Result := Conns.End_Of_Stream;
      end if;
   end Read;

   overriding procedure Write_All
     (Conn   : in out Faulty_Connection;
      Data   : Octet_Array;
      Result : out Conns.Write_Result) is
   begin
      if Conn.Fail_Write then
         if Conn.Partial then
            Result :=
              (Status => Conn.Write_Fault, Bytes_Written => Data'Length / 2);
         else
            Result := (Status => Conn.Write_Fault, Bytes_Written => 0);
         end if;
      else
         Result := (Status => Conns.Fully_Written, Bytes_Written => Data'Length);
      end if;
   end Write_All;

   overriding procedure Close (Conn : in out Faulty_Connection) is
   begin
      Conn.Closed := True;
      Conn.Close_Count := Conn.Close_Count + 1;
   end Close;

   procedure Set_Greeting (Conn : in out Faulty_Connection; Text : String) is
   begin
      Conn.Greet_Len := Text'Length;
      Conn.Greet (1 .. Text'Length) := Bytes (Text);
   end Set_Greeting;

   --  Open a session over a Faulty_Connection through the loopback doubles.
   procedure Open_Over_Faulty
     (Conn   : aliased in out Faulty_Connection;
      Rslv   : aliased in out Sup.Fixed_Resolver;
      Cnr    : aliased in out Sup.Fixed_Connector;
      S      : in out Sess.Session;
      Result : out Sess.Open_Result)
   is
      Ctx : Clk.Operation_Context;
   begin
      Cnr.Conn := Conn'Unchecked_Access;
      Sess.Open
        (S, Sess.Make_Config (Sup.Endpoint),
         Sess.Make_Backends (Rslv'Access, Cnr'Access), Ctx, Result);
   end Open_Over_Faulty;

   ---------------------------------------------------------------------------
   --  A content source that fails mid-stream and tracks its own Close
   ---------------------------------------------------------------------------

   type Failing_Source
     (Buffer : not null access constant Octet_Array; Fail_After : Natural) is
     limited new Src.Content_Source with record
      Cursor     : Natural := 0;
      Close_Count : Natural := 0;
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
   overriding procedure Close (S : in out Failing_Source);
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

   overriding procedure Close (S : in out Failing_Source) is
   begin
      S.Close_Count := S.Close_Count + 1;
   end Close;

   ---------------------------------------------------------------------------
   --  An octet sink that refuses after a chosen output position
   ---------------------------------------------------------------------------

   type Failing_Sink (Fail_At : Natural) is
     limited new Smtplib.Protocol.Octet_Sink with record
      Count : Octet_Count := 0;
   end record;
   overriding procedure Put
     (Sink : in out Failing_Sink;
      Data : Octet_Array;
      Ok   : out Boolean);
   overriding procedure Put
     (Sink : in out Failing_Sink;
      Data : Octet_Array;
      Ok   : out Boolean) is
   begin
      if Sink.Count + Octet_Count (Data'Length) > Octet_Count (Sink.Fail_At) then
         Ok := False;   --  refuse the whole Put; no octet written past the point
         return;
      end if;
      Sink.Count := Sink.Count + Octet_Count (Data'Length);
      Ok := True;
   end Put;

   ---------------------------------------------------------------------------
   --  Message providers (for the serialization fault test)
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
     (Provider : in out Counting_Ids; Value : out H.Message_Id)
   is
      pragma Unreferenced (Provider);
   begin
      Value := H.Value (H.Make_Message_Id ("m", "test.example"));
   end Next_Message_Id;

   type Seq_Boundaries is new M.Boundary_Provider with null record;
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter);
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter)
   is
      pragma Unreferenced (Provider);
   begin
      Value := M.Make_Boundary ("b0");
   end Next_Boundary;

   function Hmbox (S : String) return A.Header_Mailbox is
     (A.Value (A.Parse_Header_Mailbox (S)));

   ---------------------------------------------------------------------------
   --  FAULT-READ-001: a read failure at the greeting phase
   ---------------------------------------------------------------------------

   procedure Test_Read_Failure_Greeting (T : in out Fixture) is
      pragma Unreferenced (T);
      Conn   : aliased Faulty_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
   begin
      Conn.Fail_Read := True;
      Conn.Read_Fault := Conns.Read_Failed;
      Open_Over_Faulty (Conn, Rslv, Cnr, S, Open_R);
      Assert (not Sess.Is_Open (Open_R), "a read failure fails the open");
      Assert (Sess.Reached_Phase (Open_R) = Sess.Phase_Greeting,
              "attributed to the greeting phase");
      Assert (Sess.Reusability (Open_R) = Must_Reconnect,
              "a read failure is not reusable");
      Assert (not Sess.Is_Open (S), "no session leaks open");
      Assert (Conn.Close_Count >= 1, "the connection handle is closed");
   end Test_Read_Failure_Greeting;

   ---------------------------------------------------------------------------
   --  FAULT-WRITE-001: a write failure at the EHLO phase
   ---------------------------------------------------------------------------

   procedure Test_Write_Failure_Ehlo (T : in out Fixture) is
      pragma Unreferenced (T);
      Conn   : aliased Faulty_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
   begin
      Set_Greeting (Conn, "220 mail.example.com ready" & CRLF);
      Conn.Fail_Write := True;
      Conn.Write_Fault := Conns.Write_Failed;
      Open_Over_Faulty (Conn, Rslv, Cnr, S, Open_R);
      Assert (not Sess.Is_Open (Open_R), "a write failure fails the open");
      Assert (Sess.Reached_Phase (Open_R) = Sess.Phase_Ehlo,
              "attributed to the EHLO phase (the first client write)");
      Assert (Sess.Reusability (Open_R) = Must_Reconnect,
              "a write failure is not reusable");
      Assert (Conn.Close_Count >= 1, "the connection handle is closed");
   end Test_Write_Failure_Ehlo;

   ---------------------------------------------------------------------------
   --  FAULT-WRITE-002: a partial write at the EHLO phase
   ---------------------------------------------------------------------------

   procedure Test_Partial_Write_Ehlo (T : in out Fixture) is
      pragma Unreferenced (T);
      Conn   : aliased Faulty_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
   begin
      Set_Greeting (Conn, "220 mail.example.com ready" & CRLF);
      Conn.Fail_Write := True;
      Conn.Partial := True;
      Conn.Write_Fault := Conns.Write_Failed;
      Open_Over_Faulty (Conn, Rslv, Cnr, S, Open_R);
      Assert (not Sess.Is_Open (Open_R),
              "a partial write is never mistaken for a whole one");
      Assert (Sess.Reached_Phase (Open_R) = Sess.Phase_Ehlo,
              "attributed to the EHLO phase");
      Assert (Sess.Reusability (Open_R) = Must_Reconnect,
              "a partial write is not reusable");
   end Test_Partial_Write_Ehlo;

   ---------------------------------------------------------------------------
   --  FAULT-SOURCE-001: content source read failure mid-DATA
   ---------------------------------------------------------------------------

   procedure Test_Content_Source_Failure (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
      Ctx    : Clk.Operation_Context;
      Plan   : constant Ser.Serialization_Plan := Sup.Text_Plan;
      Envl   : constant Env.Envelope := One_Recipient;
      Body_Bytes : aliased constant Octet_Array := Bytes ("some body content");
      Source : Failing_Source (Body_Bytes'Access, Fail_After => 4);
      TR     : Txn.Transaction_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Sup.Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "go"),
                      SS.Line (250, "accepted"));
      PO : constant Txn.Prepare_Outcome :=
        Txn.Prepare (Sup.Make_Caps (Sup.Ehlo_Reply), Envl, Plan);
   begin
      Sup.Open_Ready (C, Rslv, Cnr, S, Script, Open_R);
      Assert (Sess.Is_Open (Open_R), "session opened");
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      Assert (Txn.Confidence (TR) = Txn.Outcome_Not_Accepted_Transient,
              "a pre-terminator source failure is safely Not_Accepted");
      Assert (Txn.Advises_Reconnect (TR),
              "the desynchronized session must reconnect");
      Assert (Source.Close_Count >= 1,
              "the content source is closed on failure (no leak)");
   end Test_Content_Source_Failure;

   ---------------------------------------------------------------------------
   --  FAULT-SINK-001: octet sink failure at each output position
   ---------------------------------------------------------------------------

   procedure Test_Sink_Failure (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hello world");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Tree  : constant MIME.Build_Result :=
        MIME.Make_Discrete
          (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access);
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock :=
        (D => H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
      AO    : M.Build_Outcome;
   begin
      Assert (MIME.Is_Success (Tree), "tree ok");
      M.Set_From
        (B, H.Append (H.Empty_Mailbox_List, Hmbox ("alice@example.com")));
      M.Add_To (B, A.From_Mailbox (Hmbox ("bob@example.com")), AO);
      M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Hi")));
      M.Set_Date (B, H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      M.Set_Message_Id (B, H.Value (H.Make_Message_Id ("fixed", "example.com")));
      M.Set_Mime_Root (B, MIME.Value (Tree));
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      declare
         Plan : constant Ser.Serialization_Plan :=
           Ser.Value (Ser.Plan (Msg, Ser.Default_Profile));
      begin
         --  Refuse at a range of output positions: every one fails gracefully
         --  with a structured outcome and no exception, deterministically.
         for Fail_At in reverse 0 .. 40 loop
            declare
               Snk  : Failing_Sink (Fail_At => Fail_At * 5);
               Oc1  : Ser.Serialize_Outcome;
               Snk2 : Failing_Sink (Fail_At => Fail_At * 5);
               Oc2  : Ser.Serialize_Outcome;
            begin
               Ser.Serialize (Msg, Plan, Snk, Outcome => Oc1);
               Ser.Serialize (Msg, Plan, Snk2, Outcome => Oc2);
               --  Determinism: the same refusal position yields the same result.
               Assert (Ser.Is_Success (Oc1) = Ser.Is_Success (Oc2),
                       "deterministic success/failure at a fixed position");
               Assert (Ser.Bytes_Written (Oc1) = Ser.Bytes_Written (Oc2),
                       "deterministic byte count at a fixed position");
               if not Ser.Is_Success (Oc1) then
                  Assert
                    (Errors.Message_Key (Ser.Error (Oc1))'Length >= 1,
                     "a sink refusal is a structured serialization error");
               end if;
            end;
         end loop;
      end;
   end Test_Sink_Failure;

   ---------------------------------------------------------------------------
   --  FAULT-CANCEL-001: cancellation at the greeting (open) phase
   ---------------------------------------------------------------------------

   procedure Test_Cancel_Open (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      Ctx    : Clk.Operation_Context;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
   begin
      SS.Open (C, SS.Empty_Script);
      SS.Cancel (C);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (S, Sess.Make_Config (Sup.Endpoint),
         Sess.Make_Backends (Rslv'Access, Cnr'Access), Ctx, Open_R);
      Assert (not Sess.Is_Open (Open_R), "a cancelled open does not succeed");
      Assert (Sess.Reached_Phase (Open_R) = Sess.Phase_Greeting,
              "cancellation attributed to the greeting phase");
      Assert (Sess.Reusability (Open_R) = Must_Reconnect,
              "a cancelled open is not reusable");
   end Test_Cancel_Open;

   ---------------------------------------------------------------------------
   --  FAULT-CANCEL-002: cancellation during a transaction
   ---------------------------------------------------------------------------

   procedure Test_Cancel_Transaction (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
      Ctx    : Clk.Operation_Context;
      Plan   : constant Ser.Serialization_Plan := Sup.Text_Plan;
      Envl   : constant Env.Envelope := One_Recipient;
      Body_Bytes : aliased constant Octet_Array := Bytes ("Body" & CRLF);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR     : Txn.Transaction_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Sup.Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "go"),
                      SS.Line (250, "accepted"));
      PO : constant Txn.Prepare_Outcome :=
        Txn.Prepare (Sup.Make_Caps (Sup.Ehlo_Reply), Envl, Plan);
   begin
      Sup.Open_Ready (C, Rslv, Cnr, S, Script, Open_R);
      Assert (Sess.Is_Open (Open_R), "session opened");
      SS.Cancel (C);   --  cancellation trips at the first transaction write
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      Assert (Txn.Confidence (TR) /= Txn.Outcome_Accepted,
              "a cancelled transaction is never Accepted");
      Assert (not Txn.Content_Sent (TR), "no content on a cancelled transaction");
      Assert (Txn.Advises_Reconnect (TR),
              "a cancelled transaction must reconnect");
   end Test_Cancel_Transaction;

   ---------------------------------------------------------------------------
   --  FAULT-CANCEL-003: cancellation at the QUIT phase leaves the session closed
   ---------------------------------------------------------------------------

   procedure Test_Cancel_Quit (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
      Ctx    : Clk.Operation_Context;
      Op     : Sess.Operation_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Sup.Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("QUIT"), SS.Line (221, "bye"));
   begin
      Sup.Open_Ready (C, Rslv, Cnr, S, Script, Open_R);
      Assert (Sess.Is_Open (Open_R), "session opened");
      SS.Cancel (C);
      Sess.Quit (S, Ctx, Op);
      Assert (Sess.Reusability (Op) = Closed,
              "QUIT leaves the session Closed regardless of the fault");
      Assert (not Sess.Is_Open (S), "the session is no longer open");
   end Test_Cancel_Quit;

   ---------------------------------------------------------------------------
   --  FAULT-DEADLINE-001: deadline expiry at the greeting phase
   ---------------------------------------------------------------------------

   procedure Test_Deadline_Greeting (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      Ctx    : Clk.Operation_Context;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
      --  The greeting is staged, but the connection's own read deadline is
      --  already expired at Epoch, so the greeting read reports a timeout.
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"), Fragments => 2, Delay_By => 50.0)
        & SS.On_Command (SS.Prefix ("EHLO"), Sup.Ehlo_Reply);
   begin
      SS.Open (C, Script, Deadline => Net.Deadline_At (Net.Epoch));
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (S, Sess.Make_Config (Sup.Endpoint),
         Sess.Make_Backends (Rslv'Access, Cnr'Access), Ctx, Open_R);
      Assert (not Sess.Is_Open (Open_R), "an expired deadline fails the open");
      Assert (Sess.Reached_Phase (Open_R) = Sess.Phase_Greeting,
              "the deadline is attributed to the greeting phase");
      Assert (Sess.Reusability (Open_R) = Must_Reconnect,
              "a timed-out open must reconnect");
   end Test_Deadline_Greeting;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("FAULT-READ-001: read failure at the greeting phase",
         Test_Read_Failure_Greeting'Access));
      Suite.Add_Test
        (Caller.Create ("FAULT-WRITE-001: write failure at the EHLO phase",
         Test_Write_Failure_Ehlo'Access));
      Suite.Add_Test
        (Caller.Create ("FAULT-WRITE-002: partial write at the EHLO phase",
         Test_Partial_Write_Ehlo'Access));
      Suite.Add_Test
        (Caller.Create ("FAULT-SOURCE-001: content source failure mid-DATA",
         Test_Content_Source_Failure'Access));
      Suite.Add_Test
        (Caller.Create ("FAULT-SINK-001: octet sink failure at each position",
         Test_Sink_Failure'Access));
      Suite.Add_Test
        (Caller.Create ("FAULT-CANCEL-001: cancellation at the open phase",
         Test_Cancel_Open'Access));
      Suite.Add_Test
        (Caller.Create ("FAULT-CANCEL-002: cancellation during a transaction",
         Test_Cancel_Transaction'Access));
      Suite.Add_Test
        (Caller.Create ("FAULT-CANCEL-003: cancellation at the QUIT phase",
         Test_Cancel_Quit'Access));
      Suite.Add_Test
        (Caller.Create ("FAULT-DEADLINE-001: deadline expiry at the greeting",
         Test_Deadline_Greeting'Access));
   end Add_Tests;

end Fault_Tests;
