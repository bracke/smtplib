--  Pool_Tests -- implementation. Explicit synchronization only; no sleeps.
with AUnit.Assertions;      use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;               use Smtplib;
with Smtplib.Backends;
with Smtplib.Backends.Default_Random;
with Smtplib.Configuration;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Connectors;
with Smtplib.Network.Resolution;
with Smtplib.Pools;
with Smtplib.Sessions;

with Manual_Clocks;
with Scripted_Servers;
with Tls_Doubles;

package body Pool_Tests is

   package Bk renames Smtplib.Backends;
   package DR renames Smtplib.Backends.Default_Random;
   package Cfg renames Smtplib.Configuration;
   package Net renames Smtplib.Network;
   package Clk renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Connectors renames Smtplib.Network.Connectors;
   package Res renames Smtplib.Network.Resolution;
   package Pl renames Smtplib.Pools;
   package Sess renames Smtplib.Sessions;
   package MC renames Manual_Clocks;
   package SS renames Scripted_Servers;
   package TD renames Tls_Doubles;

   use type Pl.Checkout_Status;
   use type SS.Script;
   use type Conns.Connection_Reference;

   Test_RNG : aliased DR.Os_Random_Source := DR.Make;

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

   --  Hands out pre-opened scripted connections in order (used only in serial
   --  warm-up / expiry phases, never concurrently).
   type Conn_Refs is array (1 .. 8) of Conns.Connection_Reference;
   type Seq_Connector is limited new Connectors.Connector with record
      Refs : Conn_Refs := [others => null];
      Idx  : Natural := 0;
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
      This.Idx := This.Idx + 1;
      if This.Idx <= This.Refs'Last and then This.Refs (This.Idx) /= null then
         Conn   := This.Refs (This.Idx);
         Status := Connectors.Connected;
      else
         Conn   := null;
         Status := Connectors.Connect_Failed;
      end if;
   end Connect;

   function Ehlo_Reply return String is
     (SS.Cont (250, "mail.example.com Hello") & SS.Line (250, "8BITMIME"));

   --  A session that opens cleanly (greeting + EHLO) and stays Reusable.
   function Plain_Script return SS.Script is
     (SS.Empty_Script
      & SS.Speak (SS.Line (220, "mail.example.com ready"))
      & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply));

   --  A session that opens, then desynchronizes on a garbage NOOP reply.
   function Desync_Script return SS.Script is
     (SS.Empty_Script
      & SS.Speak (SS.Line (220, "mail.example.com ready"))
      & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
      & SS.On_Command (SS.Prefix ("NOOP"), "garbage no code" & ASCII.CR & ASCII.LF));

   --  Build a plaintext relay configuration wired to the scripted transport.
   --  Distinct Host values yield distinct pool keys.
   function Pool_Config
     (Host : String;
      Rslv : access Res.Resolver'Class;
      Cnr  : access Connectors.Connector'Class) return Cfg.Client_Configuration
   is
      B  : Cfg.Configuration_Builder :=
        Cfg.Unauthenticated_Relay
          (Host, "client.example", 25, Net.Plaintext,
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
      CR := Cfg.Finalize (B);
      Assert (Cfg.Is_Success (CR), "pool config finalizes");
      return Cfg.Value (CR);
   end Pool_Config;

   ---------------------------------------------------------------------------
   --  Concurrency helpers -- protected events + an order counter
   ---------------------------------------------------------------------------

   protected type Event is
      entry Wait;
      procedure Signal;
   private
      Fired : Boolean := False;
   end Event;

   protected body Event is
      entry Wait when Fired is
      begin
         null;
      end Wait;
      procedure Signal is
      begin
         Fired := True;
      end Signal;
   end Event;

   protected type Order_Counter is
      procedure Tick (V : out Natural);
   private
      N : Natural := 0;
   end Order_Counter;

   protected body Order_Counter is
      procedure Tick (V : out Natural) is
      begin
         N := N + 1;
         V := N;
      end Tick;
   end Order_Counter;

   type Task_Result is record
      Status : Pl.Checkout_Status := Pl.Open_Failed;
      Slot   : Natural := 0;
      Reused : Boolean := False;
      Order  : Natural := 0;
   end record;

   --  A helper task: optionally wait to start, check out, record the result,
   --  signal readiness, optionally wait, then check in.
   task type Checkout_Task
     (Pool     : access Pl.Session_Pool;
      Config   : access constant Cfg.Client_Configuration;
      Ctx      : access constant Clk.Operation_Context;
      Order    : access Order_Counter;
      Start_Ev : access Event;
      Ready_Ev : access Event;
      Rel_Ev   : access Event;
      Result   : access Task_Result);

   task body Checkout_Task is
      L  : Pl.Session_Lease;
      St : Pl.Checkout_Status;
      O  : Natural;
   begin
      if Start_Ev /= null then
         Start_Ev.Wait;
      end if;
      Pl.Checkout (Pool.all, Config.all, Ctx.all, L, St);
      Order.Tick (O);
      Result.Status := St;
      Result.Order  := O;
      if St = Pl.Checked_Out then
         Result.Slot   := Pl.Slot_Of (L);
         Result.Reused := Pl.Reused (L);
      end if;
      Ready_Ev.Signal;
      if Rel_Ev /= null then
         Rel_Ev.Wait;
      end if;
      if St = Pl.Checked_Out then
         Pl.Checkin (Pool.all, L);
      end if;
   end Checkout_Task;

   ---------------------------------------------------------------------------
   --  POOL-002 (reuse): checkout -> return -> re-checkout reuses the SAME
   --  verified session (no new open).
   ---------------------------------------------------------------------------

   procedure Test_Reuse_Same_Session (T : in out Fixture) is
      pragma Unreferenced (T);
      P    : aliased Pl.Session_Pool;
      Cl   : aliased MC.Manual_Clock := MC.Create;
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : constant Clk.Operation_Context := Clk.Make_Context;
      L    : Pl.Session_Lease;
      St   : Pl.Checkout_Status;
      Slot : Natural;
   begin
      SS.Open (C1, Plain_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Pl.Configure (P, Cl'Unchecked_Access, Total_Cap => 2, Per_Key_Cap => 2);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Pool_Config ("a.example", Rslv'Access, Cnr'Access);
      begin
         Pl.Checkout (P, Conf, Ctx, L, St);
         Assert (St = Pl.Checked_Out, "first checkout opens a session");
         Assert (not Pl.Reused (L), "the first session is freshly opened");
         Slot := Pl.Slot_Of (L);
         Pl.Checkin (P, L);
         Assert (Pl.Idle_Count (P) = 1, "a reusable session is idled on return");
         Assert (Pl.Total_Count (P) = 1, "one session held");

         Pl.Checkout (P, Conf, Ctx, L, St);
         Assert (St = Pl.Checked_Out, "second checkout succeeds");
         Assert (Pl.Reused (L), "the verified idle session is reused");
         Assert (Pl.Slot_Of (L) = Slot, "the very same session is handed back");
         Assert (Pl.Total_Count (P) = 1, "no new session was opened");
         Pl.Checkin (P, L);
      end;
      Pl.Shutdown (P);
   end Test_Reuse_Same_Session;

   ---------------------------------------------------------------------------
   --  POOL-001: a returned desynchronized session is CLOSED, not re-idled.
   ---------------------------------------------------------------------------

   procedure Test_Desync_Not_Idled (T : in out Fixture) is
      pragma Unreferenced (T);
      P    : aliased Pl.Session_Pool;
      Cl   : aliased MC.Manual_Clock := MC.Create;
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : constant Clk.Operation_Context := Clk.Make_Context;
      L    : Pl.Session_Lease;
      St   : Pl.Checkout_Status;
      Op   : Sess.Operation_Result;
   begin
      SS.Open (C1, Desync_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Pl.Configure (P, Cl'Unchecked_Access, Total_Cap => 2, Per_Key_Cap => 2);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Pool_Config ("a.example", Rslv'Access, Cnr'Access);
      begin
         Pl.Checkout (P, Conf, Ctx, L, St);
         Assert (St = Pl.Checked_Out, "checkout opens a session");

         --  Desynchronize the leased session with a garbage NOOP reply.
         Sess.Noop (Pl.Session_Ref (L).all, Ctx, Op);
         Assert (not Sess.Is_Success (Op), "the garbage NOOP reply fails");
         Assert (Sess.Reusability (Pl.Session_Ref (L).all) /= Reusable,
                 "the session is no longer reusable");

         Pl.Checkin (P, L);
         Assert (Pl.Idle_Count (P) = 0,
                 "POOL-001: a desynchronized session is not re-idled");
         Assert (Pl.Total_Count (P) = 0,
                 "POOL-001: the desynchronized session was closed");
      end;
      Pl.Shutdown (P);
   end Test_Desync_Not_Idled;

   ---------------------------------------------------------------------------
   --  Capacity (total + per-key) + a checkout at capacity waits, then proceeds
   --  when one returns. Driven by explicit signaling.
   ---------------------------------------------------------------------------

   procedure Test_Capacity_Wait_Then_Proceed (T : in out Fixture) is
      pragma Unreferenced (T);
      P    : aliased Pl.Session_Pool;
      Cl   : aliased MC.Manual_Clock := MC.Create;
      C1   : aliased SS.Scripted_Connection;   --  key A
      C2   : aliased SS.Scripted_Connection;   --  key B
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : aliased Clk.Operation_Context;
      La   : Pl.Session_Lease;
      Lb   : Pl.Session_Lease;
      Sta, Stb : Pl.Checkout_Status;
   begin
      SS.Open (C1, Plain_Script);
      SS.Open (C2, Plain_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Cnr.Refs (2) := TD.As_Reference (C2'Access);
      Pl.Configure (P, Cl'Unchecked_Access, Total_Cap => 2, Per_Key_Cap => 1);

      declare
         Conf_A : aliased constant Cfg.Client_Configuration :=
           Pool_Config ("a.example", Rslv'Access, Cnr'Access);
         Conf_B : aliased constant Cfg.Client_Configuration :=
           Pool_Config ("b.example", Rslv'Access, Cnr'Access);
         Order  : aliased Order_Counter;
         Ready  : aliased Event;
         R2     : aliased Task_Result;
      begin
         --  Fill: key A (per-key A now 1) and key B (total now 2).
         Pl.Checkout (P, Conf_A, Ctx, La, Sta);
         Pl.Checkout (P, Conf_B, Ctx, Lb, Stb);
         Assert (Sta = Pl.Checked_Out and then Stb = Pl.Checked_Out,
                 "two distinct keys each open one session");
         Assert (Pl.Leased_Count (P) = 2, "both sessions are leased (total cap)");

         --  A second key-A checkout must wait: per-key A is full AND total full.
         declare
            W : Checkout_Task
              (P'Access, Conf_A'Access, Ctx'Access, Order'Access,
               null, Ready'Access, null, R2'Access);
         begin
            Pl.Await_Waiters (P, 1);
            Assert (Pl.Waiter_Count (P) = 1, "the third checkout is waiting");

            --  Returning key A's lease grants the waiter, who reuses A's slot.
            Pl.Checkin (P, La);
            Ready.Wait;   --  the waiter has completed its checkout
            Assert (R2.Status = Pl.Checked_Out,
                    "the waiter proceeds once a session returns");
            Assert (R2.Reused, "the waiter reused the returned key-A session");
         end;
         Pl.Checkin (P, Lb);
      end;
      Pl.Shutdown (P);
   end Test_Capacity_Wait_Then_Proceed;

   ---------------------------------------------------------------------------
   --  FIFO waiter order: two waiters are granted in arrival order.
   ---------------------------------------------------------------------------

   procedure Test_Fifo_Waiter_Order (T : in out Fixture) is
      pragma Unreferenced (T);
      P    : aliased Pl.Session_Pool;
      Cl   : aliased MC.Manual_Clock := MC.Create;
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : aliased Clk.Operation_Context;
      L0   : Pl.Session_Lease;
      St0  : Pl.Checkout_Status;
   begin
      SS.Open (C1, Plain_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Pl.Configure (P, Cl'Unchecked_Access, Total_Cap => 1, Per_Key_Cap => 1);

      declare
         Conf   : aliased constant Cfg.Client_Configuration :=
           Pool_Config ("a.example", Rslv'Access, Cnr'Access);
         Order  : aliased Order_Counter;
         Rb, Rc : aliased Event;
         Res_B, Res_C : aliased Task_Result;
      begin
         --  Hold the single slot.
         Pl.Checkout (P, Conf, Ctx, L0, St0);
         Assert (St0 = Pl.Checked_Out, "hold the only session");

         declare
            B : Checkout_Task
              (P'Access, Conf'Access, Ctx'Access, Order'Access,
               null, Rb'Access, null, Res_B'Access);
         begin
            Pl.Await_Waiters (P, 1);   --  B queued first
            declare
               C : Checkout_Task
                 (P'Access, Conf'Access, Ctx'Access, Order'Access,
                  null, Rc'Access, null, Res_C'Access);
            begin
               Pl.Await_Waiters (P, 2);   --  C queued second

               --  Release the slot; B (head) is granted, then B returns it and
               --  C is granted -- both reuse the single session sequentially.
               Pl.Checkin (P, L0);
               Rb.Wait;
               Rc.Wait;
               Assert (Res_B.Status = Pl.Checked_Out
                       and then Res_C.Status = Pl.Checked_Out,
                       "both waiters eventually proceed");
               Assert (Res_B.Order < Res_C.Order,
                       "FIFO: the earlier waiter is served first");
            end;
         end;
      end;
      Pl.Shutdown (P);
   end Test_Fifo_Waiter_Order;

   ---------------------------------------------------------------------------
   --  POOL-DEADLINE-001 (POOL-002): a blocked checkout carrying a short deadline
   --  wakes ITSELF and returns Timed_Out while blocked (nobody returns the slot),
   --  and leaves the FIFO queue consistent so a later checkout still works. The
   --  ~50ms wait is real time -- the timeout is the behaviour under test.
   ---------------------------------------------------------------------------

   procedure Test_Blocked_Deadline (T : in out Fixture) is
      pragma Unreferenced (T);
      P    : aliased Pl.Session_Pool;
      Cl   : aliased MC.Manual_Clock := MC.Create;
      RTC  : aliased MC.Real_Time_Clock := MC.Create_Real_Time;
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx0 : constant Clk.Operation_Context := Clk.Make_Context;
      L0, L1   : Pl.Session_Lease;
      St0, St1 : Pl.Checkout_Status;
   begin
      SS.Open (C1, Plain_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Pl.Configure (P, Cl'Unchecked_Access, Total_Cap => 1, Per_Key_Cap => 1);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Pool_Config ("a.example", Rslv'Access, Cnr'Access);
         --  A real-time clock + a 50ms deadline: it elapses in real time while
         --  the checkout is genuinely blocked on the grant barrier.
         Ctx_DL : constant Clk.Operation_Context :=
           Clk.Make_Context
             (Clock   => RTC'Access,
              Timeout => Clk.Deadline_After (RTC, 0.05));
      begin
         Pl.Checkout (P, Conf, Ctx0, L0, St0);
         Assert (St0 = Pl.Checked_Out, "hold the single session");

         --  Blocks (slot held), then times out ITSELF once the deadline elapses.
         Pl.Checkout (P, Conf, Ctx_DL, L1, St1);
         Assert (St1 = Pl.Timed_Out,
                 "POOL-002: a blocked checkout honours its deadline while blocked");
         Assert (not Pl.Is_Valid (L1), "a timed-out checkout yields no lease");
         Assert (Pl.Waiter_Count (P) = 0,
                 "the timed-out waiter left the FIFO queue clean");

         --  Queue consistent: returning the slot, a fresh checkout still works.
         Pl.Checkin (P, L0);
         Pl.Checkout (P, Conf, Ctx0, L1, St1);
         Assert (St1 = Pl.Checked_Out,
                 "a subsequent checkout still succeeds after a timed-out waiter");
         Pl.Checkin (P, L1);
      end;
      Pl.Shutdown (P);
   end Test_Blocked_Deadline;

   ---------------------------------------------------------------------------
   --  POOL-CANCEL-001 (POOL-002): a blocked checkout observes a cancellation
   --  token tripped WHILE it is blocked and returns Cancelled, leaving the FIFO
   --  queue consistent so a later checkout still works.
   ---------------------------------------------------------------------------

   procedure Test_Blocked_Cancellation (T : in out Fixture) is
      pragma Unreferenced (T);
      P    : aliased Pl.Session_Pool;
      Cl   : aliased MC.Manual_Clock := MC.Create;
      Tok  : aliased MC.Manual_Token := MC.Create_Token;
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx0 : constant Clk.Operation_Context := Clk.Make_Context;
      L0   : Pl.Session_Lease;
      St0  : Pl.Checkout_Status;
   begin
      SS.Open (C1, Plain_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Pl.Configure (P, Cl'Unchecked_Access, Total_Cap => 1, Per_Key_Cap => 1);
      declare
         Conf  : aliased constant Cfg.Client_Configuration :=
           Pool_Config ("a.example", Rslv'Access, Cnr'Access);
         Ctx_C : aliased constant Clk.Operation_Context :=
           Clk.Make_Context (Cancel => Tok'Access);
         Order : aliased Order_Counter;
         Ready : aliased Event;
         Res_W : aliased Task_Result;
      begin
         Pl.Checkout (P, Conf, Ctx0, L0, St0);
         Assert (St0 = Pl.Checked_Out, "hold the single session");

         declare
            W : Checkout_Task
              (P'Access, Conf'Access, Ctx_C'Access, Order'Access,
               null, Ready'Access, null, Res_W'Access);
            pragma Unreferenced (W);
         begin
            Pl.Await_Waiters (P, 1);
            Assert (Pl.Waiter_Count (P) = 1, "the checkout is blocked waiting");
            MC.Request_Cancel (Tok);   --  trip cancellation while it is blocked
            Ready.Wait;                --  it observes cancel and returns
            Assert (Res_W.Status = Pl.Cancelled,
                    "POOL-002: a blocked checkout honours cancellation while blocked");
         end;
         Assert (Pl.Waiter_Count (P) = 0,
                 "the cancelled waiter left the FIFO queue clean");

         --  Queue consistent: a subsequent checkout still succeeds.
         Pl.Checkin (P, L0);
         declare
            L1  : Pl.Session_Lease;
            St1 : Pl.Checkout_Status;
         begin
            Pl.Checkout (P, Conf, Ctx0, L1, St1);
            Assert (St1 = Pl.Checked_Out,
                    "a subsequent checkout still succeeds after a cancelled waiter");
            Pl.Checkin (P, L1);
         end;
      end;
      Pl.Shutdown (P);
   end Test_Blocked_Cancellation;

   ---------------------------------------------------------------------------
   --  POOL-002 (exclusive): two concurrent checkouts get DIFFERENT sessions.
   ---------------------------------------------------------------------------

   procedure Test_Exclusive_Leases (T : in out Fixture) is
      pragma Unreferenced (T);
      P    : aliased Pl.Session_Pool;
      Cl   : aliased MC.Manual_Clock := MC.Create;
      C1, C2 : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : aliased Clk.Operation_Context;
      La, Lb : Pl.Session_Lease;
      Sta, Stb : Pl.Checkout_Status;
   begin
      SS.Open (C1, Plain_Script);
      SS.Open (C2, Plain_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Cnr.Refs (2) := TD.As_Reference (C2'Access);
      Pl.Configure (P, Cl'Unchecked_Access, Total_Cap => 2, Per_Key_Cap => 2);

      declare
         Conf : aliased constant Cfg.Client_Configuration :=
           Pool_Config ("a.example", Rslv'Access, Cnr'Access);
      begin
         --  Warm two idle sessions (hold both, then return both).
         Pl.Checkout (P, Conf, Ctx, La, Sta);
         Pl.Checkout (P, Conf, Ctx, Lb, Stb);
         Assert (Sta = Pl.Checked_Out and then Stb = Pl.Checked_Out, "two open");
         Assert (Pl.Slot_Of (La) /= Pl.Slot_Of (Lb),
                 "two simultaneous leases are different sessions");
         Pl.Checkin (P, La);
         Pl.Checkin (P, Lb);
         Assert (Pl.Idle_Count (P) = 2, "two idle sessions available");

         --  Two concurrent checkouts released together.
         declare
            Order  : aliased Order_Counter;
            Start  : aliased Event;
            Rx, Ry : aliased Event;
            Relx, Rely : aliased Event;
            Res_X, Res_Y : aliased Task_Result;
            X : Checkout_Task
              (P'Access, Conf'Access, Ctx'Access, Order'Access,
               Start'Access, Rx'Access, Relx'Access, Res_X'Access);
            Y : Checkout_Task
              (P'Access, Conf'Access, Ctx'Access, Order'Access,
               Start'Access, Ry'Access, Rely'Access, Res_Y'Access);
         begin
            Start.Signal;   --  release both at once
            Rx.Wait;
            Ry.Wait;
            Assert (Res_X.Status = Pl.Checked_Out
                    and then Res_Y.Status = Pl.Checked_Out,
                    "both concurrent checkouts succeed");
            Assert (Pl.Leased_Count (P) = 2, "both are simultaneously leased");
            Assert (Res_X.Slot /= Res_Y.Slot,
                    "POOL-002: never the same session at the same time");
            Relx.Signal;
            Rely.Signal;
         end;
      end;
      Pl.Shutdown (P);
   end Test_Exclusive_Leases;

   ---------------------------------------------------------------------------
   --  Idle-expiry retires an idle session (advance the manual clock).
   ---------------------------------------------------------------------------

   procedure Test_Idle_Expiry (T : in out Fixture) is
      pragma Unreferenced (T);
      P    : aliased Pl.Session_Pool;
      Cl   : aliased MC.Manual_Clock := MC.Create;
      C1, C2 : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : constant Clk.Operation_Context :=
        Clk.Make_Context (Clock => Cl'Access);
      L    : Pl.Session_Lease;
      St   : Pl.Checkout_Status;
   begin
      SS.Open (C1, Plain_Script);
      SS.Open (C2, Plain_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Cnr.Refs (2) := TD.As_Reference (C2'Access);
      Pl.Configure
        (P, Cl'Unchecked_Access, Total_Cap => 2, Per_Key_Cap => 2,
         Max_Idle => 10.0, Max_Age => 10_000.0);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Pool_Config ("a.example", Rslv'Access, Cnr'Access);
      begin
         Pl.Checkout (P, Conf, Ctx, L, St);
         Pl.Checkin (P, L);
         Assert (Pl.Idle_Count (P) = 1, "one idle session");

         MC.Advance (Cl, 20.0);   --  past Max_Idle

         Pl.Checkout (P, Conf, Ctx, L, St);
         Assert (St = Pl.Checked_Out, "checkout still succeeds");
         Assert (not Pl.Reused (L),
                 "the idle-expired session is retired and reopened");
         Assert (Pl.Total_Count (P) = 1, "the pool did not grow");
         Pl.Checkin (P, L);
      end;
      Pl.Shutdown (P);
   end Test_Idle_Expiry;

   ---------------------------------------------------------------------------
   --  Max-age retires a session older than Max_Age.
   ---------------------------------------------------------------------------

   procedure Test_Max_Age (T : in out Fixture) is
      pragma Unreferenced (T);
      P    : aliased Pl.Session_Pool;
      Cl   : aliased MC.Manual_Clock := MC.Create;
      C1, C2 : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : constant Clk.Operation_Context :=
        Clk.Make_Context (Clock => Cl'Access);
      L    : Pl.Session_Lease;
      St   : Pl.Checkout_Status;
   begin
      SS.Open (C1, Plain_Script);
      SS.Open (C2, Plain_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Cnr.Refs (2) := TD.As_Reference (C2'Access);
      Pl.Configure
        (P, Cl'Unchecked_Access, Total_Cap => 2, Per_Key_Cap => 2,
         Max_Idle => 10_000.0, Max_Age => 10.0);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Pool_Config ("a.example", Rslv'Access, Cnr'Access);
      begin
         Pl.Checkout (P, Conf, Ctx, L, St);
         Pl.Checkin (P, L);

         MC.Advance (Cl, 20.0);   --  past Max_Age

         Pl.Checkout (P, Conf, Ctx, L, St);
         Assert (St = Pl.Checked_Out, "checkout still succeeds");
         Assert (not Pl.Reused (L),
                 "the over-age session is retired and reopened");
         Pl.Checkin (P, L);
      end;
      Pl.Shutdown (P);
   end Test_Max_Age;

   ---------------------------------------------------------------------------
   --  Deterministic shutdown: idle sessions closed, new checkouts refused.
   ---------------------------------------------------------------------------

   procedure Test_Shutdown_Refuses (T : in out Fixture) is
      pragma Unreferenced (T);
      P    : aliased Pl.Session_Pool;
      Cl   : aliased MC.Manual_Clock := MC.Create;
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : constant Clk.Operation_Context := Clk.Make_Context;
      L    : Pl.Session_Lease;
      St   : Pl.Checkout_Status;
   begin
      SS.Open (C1, Plain_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Pl.Configure (P, Cl'Unchecked_Access, Total_Cap => 2, Per_Key_Cap => 2);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Pool_Config ("a.example", Rslv'Access, Cnr'Access);
      begin
         Pl.Checkout (P, Conf, Ctx, L, St);
         Pl.Checkin (P, L);
         Assert (Pl.Idle_Count (P) = 1, "one idle session before shutdown");

         Pl.Shutdown (P);
         Assert (Pl.Is_Shut_Down (P), "the pool is shut down");
         Assert (Pl.Idle_Count (P) = 0, "idle sessions closed on shutdown");
         Assert (Pl.Total_Count (P) = 0, "no sessions leaked");

         Pl.Checkout (P, Conf, Ctx, L, St);
         Assert (St = Pl.Pool_Closed, "shutdown refuses new checkouts");
      end;
   end Test_Shutdown_Refuses;

   ---------------------------------------------------------------------------
   --  Deterministic shutdown waits for an outstanding lease (no hang, no abort).
   ---------------------------------------------------------------------------

   procedure Test_Shutdown_Waits_For_Lease (T : in out Fixture) is
      pragma Unreferenced (T);
      P    : aliased Pl.Session_Pool;
      Cl   : aliased MC.Manual_Clock := MC.Create;
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : constant Clk.Operation_Context := Clk.Make_Context;
      L    : Pl.Session_Lease;
      St   : Pl.Checkout_Status;

      task type Shutdown_Task (Pool : access Pl.Session_Pool; Done : access Event);
      task body Shutdown_Task is
      begin
         Pl.Shutdown (Pool.all);
         Done.Signal;
      end Shutdown_Task;
   begin
      SS.Open (C1, Plain_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Pl.Configure (P, Cl'Unchecked_Access, Total_Cap => 2, Per_Key_Cap => 2);
      declare
         Conf : constant Cfg.Client_Configuration :=
           Pool_Config ("a.example", Rslv'Access, Cnr'Access);
         Done : aliased Event;
      begin
         Pl.Checkout (P, Conf, Ctx, L, St);
         Assert (St = Pl.Checked_Out, "hold a lease across shutdown");
         declare
            S : Shutdown_Task (P'Access, Done'Access);
            pragma Unreferenced (S);
         begin
            --  Shutdown blocks on the quiescent barrier until the lease returns.
            Pl.Checkin (P, L);
            Done.Wait;   --  proves shutdown completed (no hang, no abort)
         end;
         Assert (Pl.Is_Shut_Down (P), "shutdown completed after the lease returned");
      end;
   end Test_Shutdown_Waits_For_Lease;

   ---------------------------------------------------------------------------
   --  Pool key: distinct keys never share; matching keys do.
   ---------------------------------------------------------------------------

   procedure Test_Pool_Key (T : in out Fixture) is
      pragma Unreferenced (T);
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Conf_A1 : constant Cfg.Client_Configuration :=
        Pool_Config ("a.example", Rslv'Access, Cnr'Access);
      Conf_A2 : constant Cfg.Client_Configuration :=
        Pool_Config ("a.example", Rslv'Access, Cnr'Access);
      Conf_B  : constant Cfg.Client_Configuration :=
        Pool_Config ("b.example", Rslv'Access, Cnr'Access);
      use type Pl.Pool_Key;
   begin
      Assert (Pl.Key_Of (Conf_A1) = Pl.Key_Of (Conf_A2),
              "same connection properties share a key");
      Assert (Pl.Key_Of (Conf_A1) /= Pl.Key_Of (Conf_B),
              "a different host is a different key");
   end Test_Pool_Key;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("POOL-001: reuse the same verified session",
         Test_Reuse_Same_Session'Access));
      Suite.Add_Test
        (Caller.Create ("POOL-001: desynchronized session closed not re-idled",
         Test_Desync_Not_Idled'Access));
      Suite.Add_Test
        (Caller.Create ("POOL-CAP: capacity waits then proceeds",
         Test_Capacity_Wait_Then_Proceed'Access));
      Suite.Add_Test
        (Caller.Create ("POOL-CAP: FIFO waiter order",
         Test_Fifo_Waiter_Order'Access));
      Suite.Add_Test
        (Caller.Create ("POOL-DEADLINE-001: blocked checkout honours its deadline",
         Test_Blocked_Deadline'Access));
      Suite.Add_Test
        (Caller.Create ("POOL-CANCEL-001: blocked checkout honours cancellation",
         Test_Blocked_Cancellation'Access));
      Suite.Add_Test
        (Caller.Create ("POOL-002: exclusive concurrent leases differ",
         Test_Exclusive_Leases'Access));
      Suite.Add_Test
        (Caller.Create ("POOL-EXP: idle-expiry retires a session",
         Test_Idle_Expiry'Access));
      Suite.Add_Test
        (Caller.Create ("POOL-EXP: max-age retires a session",
         Test_Max_Age'Access));
      Suite.Add_Test
        (Caller.Create ("POOL-SHUT: shutdown closes idle + refuses checkouts",
         Test_Shutdown_Refuses'Access));
      Suite.Add_Test
        (Caller.Create ("POOL-SHUT: shutdown waits for an outstanding lease",
         Test_Shutdown_Waits_For_Lease'Access));
      Suite.Add_Test
        (Caller.Create ("POOL-KEY: keys separate connection classes",
         Test_Pool_Key'Access));
   end Add_Tests;

end Pool_Tests;
