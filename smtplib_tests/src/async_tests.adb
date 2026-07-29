--  Async_Tests -- implementation. Explicit synchronization only; no sleeps.
with Ada.Unchecked_Deallocation;

with AUnit.Assertions;      use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;               use Smtplib;
with Smtplib.Addresses;
with Smtplib.Async;
with Smtplib.Backends;
with Smtplib.Backends.Default_Random;
with Smtplib.Configuration;
with Smtplib.Envelopes;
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
with Smtplib.Serialization;
with Smtplib.Spooling;
with Smtplib.Submission;

with Scripted_Servers;
with Tls_Doubles;

package body Async_Tests is

   package A renames Smtplib.Addresses;
   package Asy renames Smtplib.Async;
   package Bk renames Smtplib.Backends;
   package DR renames Smtplib.Backends.Default_Random;
   package Cfg renames Smtplib.Configuration;
   package Env renames Smtplib.Envelopes;
   package H renames Smtplib.Headers;
   package M renames Smtplib.Messages;
   package MIME renames Smtplib.Mime;
   package Mem renames Smtplib.Message_Sources.Memory;
   package Net renames Smtplib.Network;
   package Clk renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Connectors renames Smtplib.Network.Connectors;
   package Res renames Smtplib.Network.Resolution;
   package Ser renames Smtplib.Serialization;
   package Spl renames Smtplib.Spooling;
   package Sub renames Smtplib.Submission;
   package SS renames Scripted_Servers;
   package TD renames Tls_Doubles;

   use type Asy.Handle_State;
   use type Asy.Owned_Message;
   use type SS.Script;
   use type Conns.Connection_Reference;
   use type Sub.Submission_Outcome;

   Test_RNG : aliased DR.Os_Random_Source := DR.Make;

   procedure Free_Sealed is
     new Ada.Unchecked_Deallocation (Spl.Sealed_Message, Asy.Owned_Message);

   --  A one-shot latch: Signal opens it, Wait blocks until it is open. Used to
   --  coordinate a worker with the test task deterministically (no sleeps).
   protected type Async_Tests_Event is
      entry Wait;
      procedure Signal;
   private
      Fired : Boolean := False;
   end Async_Tests_Event;

   protected body Async_Tests_Event is
      entry Wait when Fired is
      begin
         null;
      end Wait;
      procedure Signal is
      begin
         Fired := True;
      end Signal;
   end Async_Tests_Event;

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   ---------------------------------------------------------------------------
   --  Message + plan + sealed-message builder (the caller-detached, owned bytes)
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
   function From1 (S : String) return H.Mailbox_List is
     (H.Append (H.Empty_Mailbox_List, Hmbox (S)));

   --  Build a small message, plan it, and SEAL it into a fresh heap-owned
   --  Sealed_Message (memory-only). The sealed message owns its own bytes; after
   --  this returns nothing references the transient build state.
   procedure Build_Job
     (Plan   : out Ser.Serialization_Plan;
      Sealed : out Asy.Owned_Message)
   is
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hello async world");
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
      Bo    : M.Build_Outcome;
      PO    : Ser.Plan_Outcome;
      SO    : Spl.Seal_Outcome;
   begin
      Assert (MIME.Is_Success (Tree), "tree ok");
      M.Set_From (B, From1 ("alice@example.com"));
      M.Add_To (B, A.From_Mailbox (Hmbox ("bob@example.com")), Bo);
      M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Hi")));
      M.Set_Date (B, H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      M.Set_Message_Id (B, H.Value (H.Make_Message_Id ("fixed", "example.com")));
      M.Set_Mime_Root (B, MIME.Value (Tree));
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      PO := Ser.Plan (Msg);
      Assert (Ser.Is_Success (PO), "plan ok");
      Plan := Ser.Value (PO);

      Sealed := new Spl.Sealed_Message;
      Spl.Seal
        (Message => Msg,
         Plan    => Plan,
         Policy  => Spl.Memory_Spool,
         Random  => Test_RNG,
         Sealed  => Sealed.all,
         Outcome => SO);
      Assert (Spl.Is_Success (SO), "seal ok");
   end Build_Job;

   function Rpath (S : String) return A.Reverse_Path is
     (A.Value (A.Parse_Reverse_Path (S)));
   function Fpath (S : String) return A.Forward_Path is
     (A.Value (A.Parse_Forward_Path (S)));

   function Simple_Envelope return Env.Envelope is
      E  : constant Env.Envelope :=
        Env.Create_Envelope (Rpath ("<alice@example.com>"));
      AR : constant Env.Add_Result :=
        Env.Add_Recipient (E, Fpath ("<bob@example.com>"));
   begin
      Assert (Env.Is_Success (AR), "add recipient");
      return Env.Value (AR);
   end Simple_Envelope;

   ---------------------------------------------------------------------------
   --  Transport doubles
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

   --  A task-safe connector handing out pre-opened scripted connections in
   --  order (its index is guarded, so concurrent workers stay race-free).
   type Conn_Refs is array (1 .. 16) of Conns.Connection_Reference;

   protected type Index_Gate is
      procedure Next (V : out Natural);
   private
      N : Natural := 0;
   end Index_Gate;
   protected body Index_Gate is
      procedure Next (V : out Natural) is
      begin
         N := N + 1;
         V := N;
      end Next;
   end Index_Gate;

   type Par_Connector is limited new Connectors.Connector with record
      Refs : Conn_Refs := [others => null];
      Gate : Index_Gate;
   end record;
   overriding procedure Connect
     (This          : in out Par_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status);
   overriding procedure Connect
     (This          : in out Par_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status)
   is
      pragma Unreferenced (Target, Endpoint_Info, Context);
      I : Natural;
   begin
      This.Gate.Next (I);
      if I <= This.Refs'Last and then This.Refs (I) /= null then
         Conn   := This.Refs (I);
         Status := Connectors.Connected;
      else
         Conn   := null;
         Status := Connectors.Connect_Failed;
      end if;
   end Connect;

   ---------------------------------------------------------------------------
   --  Scripts + configuration
   ---------------------------------------------------------------------------

   function Ehlo_Reply return String is
     (SS.Cont (250, "mail.example.com Hello") & SS.Line (250, "SIZE 1000000"));

   function Accept_Script return SS.Script is
     (SS.Empty_Script
      & SS.Speak (SS.Line (220, "ready"))
      & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
      & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "2.1.0 ok"))
      & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "2.1.5 ok"))
      & SS.On_Data
          (SS.Prefix ("DATA"), SS.Line (354, "go"), SS.Line (250, "accepted"))
      & SS.On_Command (SS.Prefix ("QUIT"), SS.Line (221, "bye")));

   function Reject_Script return SS.Script is
     (SS.Empty_Script
      & SS.Speak (SS.Line (220, "ready"))
      & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
      & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (550, "5.7.1 no relay")));

   function Async_Config
     (Rslv : access Res.Resolver'Class;
      Cnr  : access Connectors.Connector'Class) return Cfg.Client_Configuration
   is
      B  : Cfg.Configuration_Builder :=
        Cfg.Unauthenticated_Relay
          ("mail.example.com", "client.example", 25, Net.Plaintext,
           Cfg.Acknowledge_Unauthenticated_Relay);
      RT : constant Cfg.Client_Runtime :=
        Cfg.Make_Runtime
          (Resolver     => Rslv,
           Connector    => Cnr,
           Random       => Test_RNG'Access,
           Capabilities => Bk.No_Capabilities);
      CR : Cfg.Configuration_Result;
   begin
      Cfg.Set_Runtime (B, RT);
      Cfg.Set_Retry (B, Cfg.No_Retry);
      CR := Cfg.Finalize (B);
      Assert (Cfg.Is_Success (CR), "async config finalizes");
      return Cfg.Value (CR);
   end Async_Config;

   ---------------------------------------------------------------------------
   --  ASYNC-001/002: submit N over the scripted server -> all Succeed.
   ---------------------------------------------------------------------------

   procedure Test_Submit_N_Success (T : in out Fixture) is
      pragma Unreferenced (T);
      N     : constant := 4;
      Exec  : aliased Asy.Executor;
      Rslv  : aliased Fixed_Resolver;
      Cnr   : aliased Par_Connector;
      C     : array (1 .. N) of aliased SS.Scripted_Connection;
      Hs    : array (1 .. N) of Asy.Submission_Handle;
   begin
      for I in 1 .. N loop
         SS.Open (C (I), Accept_Script);
         Cnr.Refs (I) := TD.As_Reference (C (I)'Access);
      end loop;
      Asy.Start (Exec, Worker_Count => 2, Max_Queue => 8);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Async_Config (Rslv'Access, Cnr'Access);
      begin
         for I in 1 .. N loop
            declare
               Plan   : Ser.Serialization_Plan;
               Msg    : Asy.Owned_Message;
               Acc : Boolean;
            begin
               Build_Job (Plan, Msg);
               Asy.Submit_Async
                 (Exec, Conf, Simple_Envelope, Plan, Msg, Hs (I), Acc);
               Assert (Acc, "submission accepted");
               Assert (Msg = null, "ownership of the sealed message transferred");
            end;
         end loop;

         for I in 1 .. N loop
            Asy.Wait (Hs (I));
            Assert (Asy.Is_Complete (Hs (I)), "handle reached a terminal state");
            Assert (Asy.Status (Hs (I)) = Asy.Succeeded,
                    "the submission succeeded");
            Assert (Sub.Is_Success (Asy.Result (Hs (I))),
                    "the submission result is a success");
            Asy.Release (Hs (I));
         end loop;
      end;
      Asy.Shutdown (Exec);
      Assert (Asy.Is_Shut_Down (Exec), "executor shut down, workers joined");
   end Test_Submit_N_Success;

   ---------------------------------------------------------------------------
   --  ASYNC-002: a scripted 5xx yields a terminal Failed handle.
   ---------------------------------------------------------------------------

   procedure Test_Failure_5xx (T : in out Fixture) is
      pragma Unreferenced (T);
      Exec : aliased Asy.Executor;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Par_Connector;
      C1   : aliased SS.Scripted_Connection;
      Hd   : Asy.Submission_Handle;
      Plan : Ser.Serialization_Plan;
      Msg  : Asy.Owned_Message;
      Acc : Boolean;
   begin
      SS.Open (C1, Reject_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Asy.Start (Exec, Worker_Count => 1, Max_Queue => 4);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Async_Config (Rslv'Access, Cnr'Access);
      begin
         Build_Job (Plan, Msg);
         Asy.Submit_Async (Exec, Conf, Simple_Envelope, Plan, Msg, Hd, Acc);
         Assert (Acc, "the submission was accepted");
         Asy.Wait (Hd);
         Assert (Asy.Status (Hd) = Asy.Failed, "a 5xx submission fails");
         Assert (not Sub.Is_Success (Asy.Result (Hd)),
                 "the result is not a success");
         Assert (Sub.Outcome (Asy.Result (Hd)) = Sub.Sub_Not_Accepted_Permanent,
                 "the 5xx is a permanent non-acceptance");
      end;
      Asy.Shutdown (Exec);
   end Test_Failure_5xx;

   ---------------------------------------------------------------------------
   --  A queued submission cancelled before it runs settles Cancelled.
   ---------------------------------------------------------------------------

   procedure Test_Cancel_Queued (T : in out Fixture) is
      pragma Unreferenced (T);
      Exec  : aliased Asy.Executor;
      Rslv  : aliased Fixed_Resolver;
      Taken : aliased Async_Tests_Event;
      Gate  : aliased Async_Tests_Event;

      --  Blocks the single worker on job 1, so job 2 stays genuinely queued.
      type Block_Connector is limited new Connectors.Connector with null record;
      overriding procedure Connect
        (This          : in out Block_Connector;
         Target        : Net.Socket_Address;
         Endpoint_Info : Net.Endpoint;
         Context       : Clk.Operation_Context;
         Conn          : out Conns.Connection_Reference;
         Status        : out Connectors.Connect_Status);
      overriding procedure Connect
        (This          : in out Block_Connector;
         Target        : Net.Socket_Address;
         Endpoint_Info : Net.Endpoint;
         Context       : Clk.Operation_Context;
         Conn          : out Conns.Connection_Reference;
         Status        : out Connectors.Connect_Status)
      is
         pragma Unreferenced (This, Target, Endpoint_Info, Context);
      begin
         Taken.Signal;
         Gate.Wait;
         Conn   := null;
         Status := Connectors.Connect_Failed;
      end Connect;

      Cnr    : aliased Block_Connector;
      H1, H2 : Asy.Submission_Handle;
      P1, P2 : Ser.Serialization_Plan;
      M1, M2 : Asy.Owned_Message;
      A1, A2 : Boolean;
   begin
      Asy.Start (Exec, Worker_Count => 1, Max_Queue => 4);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Async_Config (Rslv'Access, Cnr'Access);
      begin
         Build_Job (P1, M1);
         Asy.Submit_Async (Exec, Conf, Simple_Envelope, P1, M1, H1, A1);
         Assert (A1, "job 1 accepted");
         Taken.Wait;   --  the worker is now blocked on job 1

         Build_Job (P2, M2);
         Asy.Submit_Async (Exec, Conf, Simple_Envelope, P2, M2, H2, A2);
         Assert (A2, "job 2 accepted");
         Assert (Asy.Status (H2) = Asy.Pending, "job 2 is queued");

         Asy.Cancel (H2);
         Assert (Asy.Status (H2) = Asy.Cancelled,
                 "a cancelled queued job settles Cancelled");
         Assert (Asy.Is_Complete (H2), "the cancelled handle is terminal");

         Gate.Signal;   --  release the worker; job 1 drains
      end;
      Asy.Shutdown (Exec);
   end Test_Cancel_Queued;

   ---------------------------------------------------------------------------
   --  ASYNC-WAIT-001: Wait (deadline) honours its deadline WHILE blocked -- a
   --  never-completing handle returns not-complete within the bound instead of
   --  hanging on the terminal barrier.
   ---------------------------------------------------------------------------

   procedure Test_Wait_Timeout (T : in out Fixture) is
      pragma Unreferenced (T);
      Exec  : aliased Asy.Executor;
      Rslv  : aliased Fixed_Resolver;
      Taken : aliased Async_Tests_Event;
      Gate  : aliased Async_Tests_Event;

      --  Blocks the single worker in Connect, so the job stays Running (never
      --  terminal) until the test releases Gate.
      type Block_Connector is limited new Connectors.Connector with null record;
      overriding procedure Connect
        (This          : in out Block_Connector;
         Target        : Net.Socket_Address;
         Endpoint_Info : Net.Endpoint;
         Context       : Clk.Operation_Context;
         Conn          : out Conns.Connection_Reference;
         Status        : out Connectors.Connect_Status);
      overriding procedure Connect
        (This          : in out Block_Connector;
         Target        : Net.Socket_Address;
         Endpoint_Info : Net.Endpoint;
         Context       : Clk.Operation_Context;
         Conn          : out Conns.Connection_Reference;
         Status        : out Connectors.Connect_Status)
      is
         pragma Unreferenced (This, Target, Endpoint_Info, Context);
      begin
         Taken.Signal;
         Gate.Wait;
         Conn   := null;
         Status := Connectors.Connect_Failed;
      end Connect;

      Cnr       : aliased Block_Connector;
      H1        : Asy.Submission_Handle;
      P1        : Ser.Serialization_Plan;
      M1        : Asy.Owned_Message;
      A1        : Boolean;
      Completed : Boolean;
   begin
      Asy.Start (Exec, Worker_Count => 1, Max_Queue => 4);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Async_Config (Rslv'Access, Cnr'Access);
      begin
         Build_Job (P1, M1);
         Asy.Submit_Async (Exec, Conf, Simple_Envelope, P1, M1, H1, A1);
         Assert (A1, "job accepted");
         Taken.Wait;   --  the worker is blocked in Connect; the job never completes

         --  A short real-time deadline: Wait returns not-complete within the
         --  bound rather than blocking forever on the terminal barrier.
         Asy.Wait (H1, 0.05, Completed);
         Assert (not Completed,
                 "ASYNC: Wait returns not-complete when its deadline elapses");
         Assert (not Asy.Is_Complete (H1), "the handle is still non-terminal");

         Gate.Signal;   --  release the worker; the job drains
      end;
      Asy.Shutdown (Exec);
      Assert (Asy.Is_Complete (H1),
              "ASYNC-002: the handle is terminal after shutdown");
   end Test_Wait_Timeout;

   ---------------------------------------------------------------------------
   --  ASYNC-003: a full queue reports bounded backpressure.
   ---------------------------------------------------------------------------

   procedure Test_Queue_Full (T : in out Fixture) is
      pragma Unreferenced (T);
      Exec : aliased Asy.Executor;
      Rslv : aliased Fixed_Resolver;

      --  A connector whose Connect blocks the worker (on Gate) after announcing
      --  it has started (Taken), so the queue fills behind the occupied worker.
      Taken : aliased Async_Tests_Event;
      Gate  : aliased Async_Tests_Event;

      type Block_Connector is limited new Connectors.Connector with null record;
      overriding procedure Connect
        (This          : in out Block_Connector;
         Target        : Net.Socket_Address;
         Endpoint_Info : Net.Endpoint;
         Context       : Clk.Operation_Context;
         Conn          : out Conns.Connection_Reference;
         Status        : out Connectors.Connect_Status);
      overriding procedure Connect
        (This          : in out Block_Connector;
         Target        : Net.Socket_Address;
         Endpoint_Info : Net.Endpoint;
         Context       : Clk.Operation_Context;
         Conn          : out Conns.Connection_Reference;
         Status        : out Connectors.Connect_Status)
      is
         pragma Unreferenced (This, Target, Endpoint_Info, Context);
      begin
         Taken.Signal;
         Gate.Wait;
         Conn   := null;
         Status := Connectors.Connect_Failed;
      end Connect;

      Cnr  : aliased Block_Connector;
      H1, H2, H3, H4 : Asy.Submission_Handle;
      P1, P2, P3, P4 : Ser.Serialization_Plan;
      M1, M2, M3, M4 : Asy.Owned_Message;
      A1, A2, A3, A4 : Boolean;
   begin
      Asy.Start (Exec, Worker_Count => 1, Max_Queue => 2);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Async_Config (Rslv'Access, Cnr'Access);
      begin
         Build_Job (P1, M1);
         Asy.Submit_Async (Exec, Conf, Simple_Envelope, P1, M1, H1, A1);
         Assert (A1, "job 1 accepted");
         Taken.Wait;   --  the worker has taken job 1 and is blocked in Connect

         Build_Job (P2, M2);
         Asy.Submit_Async (Exec, Conf, Simple_Envelope, P2, M2, H2, A2);
         Build_Job (P3, M3);
         Asy.Submit_Async (Exec, Conf, Simple_Envelope, P3, M3, H3, A3);
         Assert (A2 and then A3, "the queue fills to capacity (2)");

         Build_Job (P4, M4);
         Asy.Submit_Async (Exec, Conf, Simple_Envelope, P4, M4, H4, A4);
         Assert (not A4, "ASYNC-003: a full queue rejects with backpressure");
         Assert (M4 /= null, "the rejected caller keeps its message");
         Free_Sealed (M4);   --  the test still owns the rejected message

         Gate.Signal;   --  release the worker; all jobs drain (as failures)
      end;
      Asy.Shutdown (Exec);
      Assert (Asy.Is_Complete (H1) and then Asy.Is_Complete (H2)
              and then Asy.Is_Complete (H3),
              "every accepted handle reaches a terminal state");
   end Test_Queue_Full;

   ---------------------------------------------------------------------------
   --  ASYNC-002: a worker-side exception is contained -> Failed handle, and the
   --  executor keeps processing later jobs.
   ---------------------------------------------------------------------------

   procedure Test_Worker_Exception_Contained (T : in out Fixture) is
      pragma Unreferenced (T);
      Exec : aliased Asy.Executor;
      Rslv : aliased Fixed_Resolver;
      C2   : aliased SS.Scripted_Connection;

      --  Raises on the first Connect (a worker-side exception), then hands back
      --  a good connection for the second job.
      type Raise_Connector is limited new Connectors.Connector with record
         Count : Natural := 0;
         Good  : Conns.Connection_Reference := null;
      end record;
      overriding procedure Connect
        (This          : in out Raise_Connector;
         Target        : Net.Socket_Address;
         Endpoint_Info : Net.Endpoint;
         Context       : Clk.Operation_Context;
         Conn          : out Conns.Connection_Reference;
         Status        : out Connectors.Connect_Status);
      overriding procedure Connect
        (This          : in out Raise_Connector;
         Target        : Net.Socket_Address;
         Endpoint_Info : Net.Endpoint;
         Context       : Clk.Operation_Context;
         Conn          : out Conns.Connection_Reference;
         Status        : out Connectors.Connect_Status)
      is
         pragma Unreferenced (Target, Endpoint_Info, Context);
      begin
         This.Count := This.Count + 1;
         if This.Count = 1 then
            raise Program_Error with "injected worker fault";
         end if;
         Conn   := This.Good;
         Status := Connectors.Connected;
      end Connect;

      Cnr  : aliased Raise_Connector;
      H1, H2 : Asy.Submission_Handle;
      P1, P2 : Ser.Serialization_Plan;
      M1, M2 : Asy.Owned_Message;
      A1, A2 : Boolean;
   begin
      SS.Open (C2, Accept_Script);
      Cnr.Good := TD.As_Reference (C2'Access);
      Asy.Start (Exec, Worker_Count => 1, Max_Queue => 4);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Async_Config (Rslv'Access, Cnr'Access);
      begin
         Build_Job (P1, M1);
         Asy.Submit_Async (Exec, Conf, Simple_Envelope, P1, M1, H1, A1);
         Asy.Wait (H1);
         Assert (Asy.Status (H1) = Asy.Failed,
                 "a worker-side exception becomes a Failed handle (contained)");

         --  The executor and its worker survived: a later job still runs.
         Build_Job (P2, M2);
         Asy.Submit_Async (Exec, Conf, Simple_Envelope, P2, M2, H2, A2);
         Assert (A2, "the executor still accepts work after a worker fault");
         Asy.Wait (H2);
         Assert (Asy.Status (H2) = Asy.Succeeded,
                 "the executor keeps processing: the next job succeeds");
      end;
      Asy.Shutdown (Exec);
   end Test_Worker_Exception_Contained;

   ---------------------------------------------------------------------------
   --  Deterministic shutdown drives every outstanding handle terminal + joins.
   ---------------------------------------------------------------------------

   procedure Test_Shutdown_Drives_Terminal (T : in out Fixture) is
      pragma Unreferenced (T);
      N     : constant := 4;
      Exec  : aliased Asy.Executor;
      Rslv  : aliased Fixed_Resolver;
      Cnr   : aliased Par_Connector;
      C     : array (1 .. N) of aliased SS.Scripted_Connection;
      Hs    : array (1 .. N) of Asy.Submission_Handle;
   begin
      for I in 1 .. N loop
         SS.Open (C (I), Accept_Script);
         Cnr.Refs (I) := TD.As_Reference (C (I)'Access);
      end loop;
      Asy.Start (Exec, Worker_Count => 1, Max_Queue => 8);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Async_Config (Rslv'Access, Cnr'Access);
         Acc : Boolean;
      begin
         for I in 1 .. N loop
            declare
               Plan : Ser.Serialization_Plan;
               Msg  : Asy.Owned_Message;
            begin
               Build_Job (Plan, Msg);
               Asy.Submit_Async
                 (Exec, Conf, Simple_Envelope, Plan, Msg, Hs (I), Acc);
               Assert (Acc, "submission accepted");
            end;
         end loop;

         --  Shut down without waiting: queued jobs settle Cancelled, the running
         --  one finishes, the worker joins -- every handle ends terminal.
         Asy.Shutdown (Exec);
         Assert (Asy.Is_Shut_Down (Exec), "executor stopped, worker joined");
         for I in 1 .. N loop
            Assert (Asy.Is_Complete (Hs (I)),
                    "ASYNC-002: every outstanding handle is terminal after shutdown");
         end loop;
      end;
   end Test_Shutdown_Drives_Terminal;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("ASYNC-001: submit N over the scripted server succeed",
         Test_Submit_N_Success'Access));
      Suite.Add_Test
        (Caller.Create ("ASYNC-002: a scripted 5xx yields a Failed handle",
         Test_Failure_5xx'Access));
      Suite.Add_Test
        (Caller.Create ("ASYNC-002: cancel a queued submission",
         Test_Cancel_Queued'Access));
      Suite.Add_Test
        (Caller.Create ("ASYNC-WAIT-001: Wait honours its deadline while blocked",
         Test_Wait_Timeout'Access));
      Suite.Add_Test
        (Caller.Create ("ASYNC-003: a full queue rejects with backpressure",
         Test_Queue_Full'Access));
      Suite.Add_Test
        (Caller.Create ("ASYNC-002: a worker exception is contained",
         Test_Worker_Exception_Contained'Access));
      Suite.Add_Test
        (Caller.Create ("ASYNC-002: shutdown drives every handle terminal",
         Test_Shutdown_Drives_Terminal'Access));
   end Add_Tests;

end Async_Tests;
