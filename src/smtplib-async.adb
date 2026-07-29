--  Smtplib.Async (body) -- the protected coordinator (bounded queue, per-slot
--  status, cancellation flags), the worker lifecycle barrier, the owned worker
--  tasks, and the deterministic shutdown. Each worker runs the synchronous
--  Submission.Submit and NOTHING else (ASYNC-001); a worker-side exception is
--  contained and becomes a Failed handle (ASYNC-002).
with Ada.Unchecked_Deallocation;

with Smtplib.Network.Clocks;

package body Smtplib.Async is

   package Clocks renames Smtplib.Network.Clocks;

   ---------------------------------------------------------------------------
   --  Message freeing -- transferred sealed messages are Disposed (spool file
   --  unlinked) and freed OUTSIDE the protected object by whichever party owns
   --  the terminal slot (the worker for a run job, the canceller / shutdown for
   --  a queued job). A slot is owned by exactly one of them, so never double-freed.
   ---------------------------------------------------------------------------

   procedure Free_Sealed is
     new Ada.Unchecked_Deallocation (Spl.Sealed_Message, Owned_Message);

   procedure Free_Message (J : in out Job_Record) is
   begin
      if J.Message /= null then
         Spl.Dispose (J.Message.all);
         Free_Sealed (J.Message);
         J.Message := null;
      end if;
   end Free_Message;

   ---------------------------------------------------------------------------
   --  The cancellation token a worker hands to Submission.Submit. It polls the
   --  coordinator's per-slot cancel flag, so Cancel and Shutdown reach an
   --  in-flight submission cooperatively (no unsafe abort).
   ---------------------------------------------------------------------------

   type Job_Cancel_Token is new Clocks.Cancellation_Token with record
      Env : access Shared_State;
      Id  : Job_Id;
   end record;

   overriding function Is_Cancelled (Token : Job_Cancel_Token) return Boolean is
     (Token.Env.Coord.Cancel_Requested (Token.Id));

   ---------------------------------------------------------------------------
   --  Coordinator
   ---------------------------------------------------------------------------

   protected body Coordinator is

      procedure Configure (Max_Queue : Positive) is
      begin
         Cap_Queue := Positive'Min (Max_Queue, Max_Queue_Ceiling);
      end Configure;

      procedure Reserve (Id : out Job_Count; Ok : out Boolean) is
      begin
         Id := 0;
         Ok := False;
         if Run = Stopped_State then
            return;
         end if;
         if Pending_N >= Cap_Queue or else Used_N >= Max_Async_Slots then
            return;
         end if;
         for I in Job_Id loop
            if not In_Use (I) then
               In_Use (I)     := True;
               Slot_State (I) := Pending;
               Cancel_Req (I) := False;
               Used_N := Used_N + 1;
               Id := I;
               Ok := True;
               return;
            end if;
         end loop;
      end Reserve;

      procedure Enqueue (Id : Job_Id) is
      begin
         Slot_State (Id) := Pending;
         Ready (R_Tail)  := Id;
         R_Tail := (if R_Tail = Max_Async_Slots then 1 else R_Tail + 1);
         Pending_N := Pending_N + 1;
      end Enqueue;

      entry Take (Id : out Job_Count; Stop : out Boolean)
        when Pending_N > 0 or else Run = Stopped_State is
      begin
         if Pending_N > 0 then
            Id := Ready (R_Head);
            R_Head := (if R_Head = Max_Async_Slots then 1 else R_Head + 1);
            Pending_N := Pending_N - 1;
            Slot_State (Id) := Running;
            Stop := False;
         else
            Id := 0;
            Stop := True;
         end if;
      end Take;

      procedure Complete (Id : Job_Id; Final : Terminal_State) is
      begin
         Slot_State (Id) := Final;
      end Complete;

      function Cancel_Requested (Id : Job_Id) return Boolean is
        (Cancel_Req (Id));

      procedure Remove_From_Ready (Id : Job_Id) is
         N   : constant Natural := Pending_N;
         Buf : Ready_Ring := [others => 0];
         K   : Natural := 0;
         P   : Positive := R_Head;
      begin
         for I in 1 .. N loop
            if Ready (P) /= Id then
               K := K + 1;
               Buf (K) := Ready (P);
            end if;
            P := (if P = Max_Async_Slots then 1 else P + 1);
         end loop;
         R_Head    := 1;
         R_Tail    := 1;
         Pending_N := 0;
         for I in 1 .. K loop
            Ready (R_Tail) := Buf (I);
            R_Tail := (if R_Tail = Max_Async_Slots then 1 else R_Tail + 1);
            Pending_N := Pending_N + 1;
         end loop;
      end Remove_From_Ready;

      procedure Cancel (Id : Job_Id; Was_Queued : out Boolean) is
      begin
         Was_Queued := False;
         case Slot_State (Id) is
            when Pending =>
               Remove_From_Ready (Id);
               Slot_State (Id) := Cancelled;
               Was_Queued := True;
            when Running =>
               Cancel_Req (Id) := True;
            when others =>
               null;
         end case;
      end Cancel;

      procedure Release (Id : Job_Id) is
      begin
         if In_Use (Id) and then Slot_State (Id) in Terminal_State then
            In_Use (Id)     := False;
            Cancel_Req (Id) := False;
            Slot_State (Id) := Cancelled;
            Used_N := Used_N - 1;
         end if;
      end Release;

      procedure Begin_Stop
        (Cancel_In_Flight : Boolean; To_Free : out Bool_Array) is
      begin
         To_Free := [others => False];
         Run := Stopped_State;
         for I in Job_Id loop
            if In_Use (I) then
               case Slot_State (I) is
                  when Pending =>
                     Slot_State (I) := Cancelled;
                     To_Free (I)    := True;
                  when Running =>
                     if Cancel_In_Flight then
                        Cancel_Req (I) := True;
                     end if;
                  when others =>
                     null;
               end case;
            end if;
         end loop;
         R_Head    := 1;
         R_Tail    := 1;
         Pending_N := 0;
      end Begin_Stop;

      function State (Id : Job_Id) return Handle_State is (Slot_State (Id));
      function Queued_Count return Natural is (Pending_N);
      function Is_Stopped return Boolean is (Run = Stopped_State);

      entry Await_Terminal (for Id in Job_Id)
        when Slot_State (Id) in Terminal_State is
      begin
         null;
      end Await_Terminal;

   end Coordinator;

   ---------------------------------------------------------------------------
   --  Worker_Barrier
   ---------------------------------------------------------------------------

   protected body Worker_Barrier is

      procedure Register (N : Natural) is
      begin
         Active := N;
         if N > 0 then
            Any_Started := True;
         end if;
      end Register;

      procedure Note_Stopped is
      begin
         if Active > 0 then
            Active := Active - 1;
         end if;
      end Note_Stopped;

      entry Await_All_Stopped when Any_Started and then Active = 0 is
      begin
         null;
      end Await_All_Stopped;

   end Worker_Barrier;

   ---------------------------------------------------------------------------
   --  Run one job -- ASYNC-001 (delegate) + ASYNC-002 (contain any exception)
   ---------------------------------------------------------------------------

   procedure Run_Job (Env : access Shared_State; Id : Job_Id) is
      Final : Terminal_State := Failed;
   begin
      declare
         Tok : aliased Job_Cancel_Token := (Env => Env, Id => Id);
         Ctx : constant Clocks.Operation_Context :=
           Clocks.Make_Context (Cancel => Tok'Unchecked_Access);
      begin
         Sub.Submit
           (Config     => Env.Jobs (Id).Config,
            Recipients => Env.Jobs (Id).Recipients,
            Plan       => Env.Jobs (Id).Plan,
            Source     => Env.Jobs (Id).Message.all,
            Context    => Ctx,
            Result     => Env.Results (Id));
         case Sub.Outcome (Env.Results (Id)) is
            when Sub.Sub_Accepted | Sub.Sub_Partial =>
               Final := Succeeded;
            when Sub.Sub_Cancelled =>
               Final := Cancelled;
            when others =>
               Final := Failed;
         end case;
      exception
         when others =>
            --  Contained: the default Results (Id) is already a failure result.
            Final := Failed;
      end;
      Free_Message (Env.Jobs (Id));
      Env.Coord.Complete (Id, Final);
   exception
      when others =>
         begin
            Free_Message (Env.Jobs (Id));
         exception
            when others =>
               null;
         end;
         Env.Coord.Complete (Id, Failed);
   end Run_Job;

   ---------------------------------------------------------------------------
   --  Worker task
   ---------------------------------------------------------------------------

   task body Worker is
   begin
      loop
         declare
            Id   : Job_Count;
            Stop : Boolean;
         begin
            Env.Coord.Take (Id, Stop);
            exit when Stop;
            if Id /= 0 then
               Run_Job (Env, Id);
            end if;
         end;
      end loop;
      Env.Barrier.Note_Stopped;
   exception
      when others =>
         Env.Barrier.Note_Stopped;
   end Worker;

   ---------------------------------------------------------------------------
   --  Non-protected operations
   ---------------------------------------------------------------------------

   procedure Start
     (Exec         : in out Executor;
      Worker_Count : Positive := 2;
      Max_Queue    : Positive := 32)
   is
   begin
      if Exec.Started then
         return;
      end if;
      if Exec.Shared = null then
         Exec.Shared := new Shared_State;
      end if;
      Exec.Shared.Coord.Configure (Max_Queue);
      Exec.Count := Positive'Min (Worker_Count, Max_Async_Workers);
      Exec.Shared.Barrier.Register (Exec.Count);
      for I in 1 .. Exec.Count loop
         Exec.Pool (I) := new Worker (Env => Exec.Shared);
      end loop;
      Exec.Started := True;
   end Start;

   procedure Submit_Async
     (Exec       : aliased in out Executor;
      Config     : Cfg.Client_Configuration;
      Recipients : Env.Envelope;
      Plan       : Ser.Serialization_Plan;
      Message    : in out Owned_Message;
      Handle     : out Submission_Handle;
      Accepted   : out Boolean)
   is
      Id    : Job_Count;
      Ok    : Boolean;
      Fresh : Sub.Submission_Result;
   begin
      Handle   := No_Handle;
      Accepted := False;
      if Exec.Shared = null then
         return;   --  not started; nothing to submit to
      end if;
      Exec.Shared.Coord.Reserve (Id, Ok);
      if not Ok then
         return;
      end if;
      Exec.Shared.Jobs (Id).Config     := Config;
      Exec.Shared.Jobs (Id).Recipients := Recipients;
      Exec.Shared.Jobs (Id).Plan       := Plan;
      Exec.Shared.Jobs (Id).Message    := Message;   --  ownership transfer
      Exec.Shared.Results (Id)         := Fresh;      --  clean failure default
      Message := null;                                --  caller's handle nulled
      Exec.Shared.Coord.Enqueue (Id);
      Handle   := (Env => Exec.Shared, Id => Id);
      Accepted := True;
   end Submit_Async;

   function Status (Handle : Submission_Handle) return Handle_State is
   begin
      if Handle.Env = null or else Handle.Id = 0 then
         return Failed;
      end if;
      return Handle.Env.Coord.State (Handle.Id);
   end Status;

   function Is_Complete (Handle : Submission_Handle) return Boolean is
     (Status (Handle) in Terminal_State);

   procedure Cancel (Handle : Submission_Handle) is
      Was_Queued : Boolean;
   begin
      if Handle.Env = null or else Handle.Id = 0 then
         return;
      end if;
      Handle.Env.Coord.Cancel (Handle.Id, Was_Queued);
      if Was_Queued then
         Free_Message (Handle.Env.Jobs (Handle.Id));
      end if;
   end Cancel;

   procedure Wait (Handle : Submission_Handle) is
   begin
      if Handle.Env = null or else Handle.Id = 0 then
         return;
      end if;
      Handle.Env.Coord.Await_Terminal (Handle.Id);
   end Wait;

   procedure Wait
     (Handle    : Submission_Handle;
      Timeout   : Duration;
      Completed : out Boolean) is
   begin
      if Handle.Env = null or else Handle.Id = 0 then
         Completed := True;   --  a null handle is trivially "not pending"
         return;
      end if;
      --  Timed entry call: complete the terminal rendezvous if it happens within
      --  Timeout, otherwise the delay alternative fires and we report not-yet-
      --  terminal. The deadline is honoured WHILE blocked, so a never-completing
      --  handle still returns within the bound (never a pure unbounded barrier).
      select
         Handle.Env.Coord.Await_Terminal (Handle.Id);
         Completed := True;
      or
         delay Timeout;
         Completed := Is_Complete (Handle);
      end select;
   end Wait;

   function Result (Handle : Submission_Handle) return Sub.Submission_Result is
      Default : Sub.Submission_Result;
   begin
      if Handle.Env = null or else Handle.Id = 0 then
         return Default;
      end if;
      return Handle.Env.Results (Handle.Id);
   end Result;

   procedure Release (Handle : Submission_Handle) is
   begin
      if Handle.Env = null or else Handle.Id = 0 then
         return;
      end if;
      Handle.Env.Coord.Release (Handle.Id);
   end Release;

   procedure Shutdown
     (Exec            : in out Executor;
      Cancel_In_Flight : Boolean := False)
   is
      To_Free : Bool_Array;
   begin
      if Exec.Shared = null then
         return;
      end if;
      if Exec.Shared.Coord.Is_Stopped then
         if Exec.Started then
            Exec.Shared.Barrier.Await_All_Stopped;
         end if;
         return;
      end if;
      Exec.Shared.Coord.Begin_Stop (Cancel_In_Flight, To_Free);
      for I in Job_Id loop
         if To_Free (I) then
            Free_Message (Exec.Shared.Jobs (I));
         end if;
      end loop;
      if Exec.Started then
         Exec.Shared.Barrier.Await_All_Stopped;
      end if;
   end Shutdown;

   function Queued_Count (Exec : Executor) return Natural is
     (if Exec.Shared = null then 0 else Exec.Shared.Coord.Queued_Count);

   function Worker_Count (Exec : Executor) return Natural is (Exec.Count);

   function Is_Shut_Down (Exec : Executor) return Boolean is
     (if Exec.Shared = null then False else Exec.Shared.Coord.Is_Stopped);

end Smtplib.Async;
