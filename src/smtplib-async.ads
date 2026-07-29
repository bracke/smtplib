--  Smtplib.Async -- asynchronous submission as a bounded WRAPPER over the
--  synchronous submission engine (section 40). This is the second and last unit
--  in the library that uses native Ada tasking; it adds NO protocol or engine
--  logic of its own.
--
--  ASYNC-001 -- DELEGATION, NOT A SECOND ENGINE. Each worker task runs the
--  existing synchronous Smtplib.Submission.Submit and nothing more. There is one
--  SMTP engine in the library; Async only schedules calls into it.
--
--  THE EXECUTOR is a bounded, fixed set of owned worker tasks (Worker_Count,
--  capped at Max_Async_Workers) draining a bounded submission queue
--  (Max_Async_Queue_Length). No hidden task exists before Start; Start activates
--  exactly Worker_Count workers, each owned by the executor and deregistering on
--  exit, so shutdown is observable and clean -- the jobs_runtime pool pattern.
--
--  MESSAGE OWNERSHIP (section 47) -- NO ALIASING OF CALLER-STACK DATA. Submit_Async
--  does NOT take a bare limited Messages.Message by reference. It takes a
--  self-contained, caller-detached message: a heap-owned Spooling.Sealed_Message
--  (a repeatable, byte-stable source that owns its own bytes, in memory or a
--  spool file) whose OWNERSHIP TRANSFERS to the executor, together with an
--  explicit Envelope and the immutable Client_Configuration -- all by value. The
--  worker therefore processes the submission long after the caller's frame has
--  exited, with no pointer into the caller's stack. The caller's Owned_Message
--  handle is set to null on acceptance to make the transfer explicit; the
--  executor Disposes and frees the sealed message when the job leaves the queue.
--
--  EVERY HANDLE REACHES A TERMINAL STATE (ASYNC-002) under success, failure,
--  cancellation, executor shutdown, and a worker-side exception. A worker
--  exception is contained at the boundary and becomes a Failed handle; it never
--  kills the worker or the executor. Shutdown stops accepting, drives every
--  queued job terminal (Cancelled), lets in-flight jobs finish (or cancels them
--  per policy), joins all workers on a protected barrier (never an unsafe abort),
--  and leaves no orphaned handle.
--
--  BOUNDED (ASYNC-003). The submission queue and the handle registry are
--  fixed-capacity; Submit_Async reports backpressure (Accepted False) rather than
--  growing. Nothing on the input path is unbounded.
--
--  NO COMPLETION CALLBACKS. To keep the task-safety story simple and safe, Async
--  exposes only nonblocking queries (Status / Is_Complete / Result) and a
--  blocking Wait; it runs no caller code on a worker task, so there is no
--  callback re-entrancy or unknown-context hazard to document.
--
--  TASK-SAFETY (section 47). Executor: protected coordination with owned worker
--  tasks. Submission_Handle: a small value referencing protected status and an
--  explicitly-owned result slot; its queries are task-safe. A given handle has a
--  single logical owner (the submitter).
with Smtplib.Configuration;
with Smtplib.Envelopes;
with Smtplib.Serialization;
with Smtplib.Spooling;
with Smtplib.Submission;

package Smtplib.Async is

   package Cfg renames Smtplib.Configuration;
   package Env renames Smtplib.Envelopes;
   package Ser renames Smtplib.Serialization;
   package Spl renames Smtplib.Spooling;
   package Sub renames Smtplib.Submission;

   ---------------------------------------------------------------------------
   --  Compile-time ceilings (invariant CORE-003 / ASYNC-003)
   ---------------------------------------------------------------------------

   --  The most worker tasks an executor can own, the most jobs the handle
   --  registry can hold at once, and the largest submission-queue length. All
   --  fixed at compile time; configured values are clamped to these.
   Max_Async_Workers : constant := 16;
   Max_Async_Slots   : constant := 32;
   Max_Queue_Ceiling : constant := 32;

   ---------------------------------------------------------------------------
   --  Owned message (transferred to the executor)
   ---------------------------------------------------------------------------

   --  A heap-owned sealed message. Submit_Async takes ownership of the referent;
   --  after a successful submit the caller's value is null. The executor Disposes
   --  and frees it once the job is out of the queue. Never point this at a
   --  stack object -- it must own its bytes (that is what Spooling.Seal produces).
   type Owned_Message is access all Spl.Sealed_Message;

   ---------------------------------------------------------------------------
   --  The executor
   ---------------------------------------------------------------------------

   --  A bounded async submission executor. Limited: it owns its worker tasks and
   --  the handle registry and is never copied. Protected concurrent coordination.
   type Executor is limited private;

   --  Activate the executor with Worker_Count worker tasks (capped at
   --  Max_Async_Workers) draining a queue bounded by Max_Queue (capped at
   --  Max_Queue_Ceiling). Idempotent: a second call does nothing. No task exists
   --  before Start.
   --  @param Exec The executor, started in place.
   --  @param Worker_Count The number of worker tasks to activate.
   --  @param Max_Queue The maximum number of queued (pending) submissions.
   procedure Start
     (Exec         : in out Executor;
      Worker_Count : Positive := 2;
      Max_Queue    : Positive := 32);

   ---------------------------------------------------------------------------
   --  Handles
   ---------------------------------------------------------------------------

   --  The lifecycle state of a submission handle. Pending and Running are
   --  non-terminal; Succeeded, Failed, and Cancelled are terminal.
   type Handle_State is (Pending, Running, Succeeded, Failed, Cancelled);

   subtype Terminal_State is Handle_State range Succeeded .. Cancelled;

   --  A handle to an enqueued submission. A small copyable token referencing the
   --  executor's protected status and the job's result slot. One logical owner.
   type Submission_Handle is private;

   --  The null handle (references no job).
   No_Handle : constant Submission_Handle;

   ---------------------------------------------------------------------------
   --  Submit (ownership transfers -- see the package comment)
   ---------------------------------------------------------------------------

   --  Enqueue an asynchronous submission of the sealed Message (ownership
   --  transferred) to Recipients under Config. Returns a handle. On acceptance
   --  Message is set to null (the executor owns it now) and Accepted is True; if
   --  the queue or the registry is full, Accepted is False, Handle is No_Handle,
   --  and the caller retains ownership of Message (bounded backpressure,
   --  ASYNC-003). The worker will run the synchronous Submission.Submit with the
   --  sealed message as its repeatable source (ASYNC-001).
   --  @param Exec The started executor.
   --  @param Config The immutable client configuration (by value).
   --  @param Recipients The transaction envelope (by value).
   --  @param Plan The message's serialization plan (by value).
   --  @param Message The heap-owned sealed message; ownership transfers, and the
   --     value is nulled on acceptance.
   --  @param Handle The submission handle (No_Handle when not accepted).
   --  @param Accepted Whether the submission was enqueued.
   procedure Submit_Async
     (Exec       : aliased in out Executor;
      Config     : Cfg.Client_Configuration;
      Recipients : Env.Envelope;
      Plan       : Ser.Serialization_Plan;
      Message    : in out Owned_Message;
      Handle     : out Submission_Handle;
      Accepted   : out Boolean);

   ---------------------------------------------------------------------------
   --  Handle operations
   ---------------------------------------------------------------------------

   --  The current lifecycle state of the handle's job. Nonblocking.
   function Status (Handle : Submission_Handle) return Handle_State;

   --  Whether the handle has reached a terminal state. Nonblocking.
   function Is_Complete (Handle : Submission_Handle) return Boolean;

   --  Request cancellation. A still-queued job is dequeued and settled Cancelled;
   --  an in-flight job is asked to stop cooperatively (its submission observes
   --  cancellation at the next boundary) and settles Cancelled or Failed; an
   --  already-terminal job is unaffected. Idempotent.
   --  @param Handle The handle to cancel.
   procedure Cancel (Handle : Submission_Handle);

   --  Block until the handle reaches a terminal state. Never busy-waits (it waits
   --  on a protected barrier) and never hangs: shutdown drives every handle
   --  terminal, so Wait always returns.
   --  @param Handle The handle to wait on.
   procedure Wait (Handle : Submission_Handle);

   --  Block until the handle reaches a terminal state OR the deadline elapses,
   --  whichever comes first, honouring the deadline WHILE blocked via a timed
   --  wait on the terminal barrier (a real-time bound, so it returns even for a
   --  never-completing handle). Completed is True when the handle is terminal on
   --  return, False when the deadline elapsed first. A null handle is trivially
   --  complete. Never busy-waits.
   --  @param Handle The handle to wait on.
   --  @param Timeout The maximum real-time span to wait.
   --  @param Completed True if terminal, False if the timeout elapsed first.
   procedure Wait
     (Handle    : Submission_Handle;
      Timeout   : Duration;
      Completed : out Boolean);

   --  The submission result once the handle is terminal. Before completion (and
   --  for No_Handle) this is a default failure result; callers gate on
   --  Is_Complete / Wait first.
   --  @param Handle The terminal handle.
   --  @return The submission result.
   function Result (Handle : Submission_Handle) return Sub.Submission_Result;

   --  Release the handle's registry slot back to the executor once the caller has
   --  consumed the result. Frees capacity for future submissions. A no-op on a
   --  non-terminal handle or No_Handle. After Release the handle must not be used.
   --  @param Handle The terminal handle to release.
   procedure Release (Handle : Submission_Handle);

   ---------------------------------------------------------------------------
   --  Shutdown (deterministic) + inspection
   ---------------------------------------------------------------------------

   --  Stop accepting new submissions, drive every queued job terminal
   --  (Cancelled), optionally ask in-flight jobs to cancel, join all worker tasks
   --  on a barrier, and leave every outstanding handle terminal. No orphaned
   --  handle, no leaked message, no unsafe abort. Idempotent.
   --  @param Exec The executor to shut down.
   --  @param Cancel_In_Flight Whether to ask running jobs to cancel (else they
   --     run to completion before their worker exits).
   procedure Shutdown
     (Exec            : in out Executor;
      Cancel_In_Flight : Boolean := False);

   --  How many jobs are currently queued (pending), for operators and tests.
   function Queued_Count (Exec : Executor) return Natural;

   --  How many worker tasks are active.
   function Worker_Count (Exec : Executor) return Natural;

   --  Whether the executor has been shut down.
   function Is_Shut_Down (Exec : Executor) return Boolean;

private

   ---------------------------------------------------------------------------
   --  Job registry
   ---------------------------------------------------------------------------

   subtype Job_Id is Positive range 1 .. Max_Async_Slots;
   subtype Job_Count is Natural range 0 .. Max_Async_Slots;

   --  A job's self-contained inputs (all by value except the transferred,
   --  heap-owned sealed message). Held OUTSIDE the protected object; a slot's
   --  data is touched only by its current owner (the submitter before enqueue,
   --  then the worker after take, then the completer).
   type Job_Record is record
      Config     : Cfg.Client_Configuration;
      Recipients : Env.Envelope;
      Plan       : Ser.Serialization_Plan;
      Message    : Owned_Message := null;
   end record;

   type Job_Array is array (Job_Id) of Job_Record;
   type Result_Array is array (Job_Id) of Sub.Submission_Result;
   type Slot_State_Array is array (Job_Id) of Handle_State;
   type Bool_Array is array (Job_Id) of Boolean;

   --  The ready ring (FIFO of pending job ids).
   type Ready_Ring is array (1 .. Max_Async_Slots) of Job_Count;

   type Run_State is (Running_State, Stopped_State);

   ---------------------------------------------------------------------------
   --  Coordinator -- the protected queue, status, and cancellation flags
   ---------------------------------------------------------------------------

   protected type Coordinator is

      procedure Configure (Max_Queue : Positive);

      --  Reserve a free slot for a new submission. Ok is False under
      --  backpressure (registry full or the pending queue at capacity).
      procedure Reserve (Id : out Job_Count; Ok : out Boolean);

      --  Mark a reserved slot pending and enqueue it (after the caller filled the
      --  job data). Wakes a worker.
      procedure Enqueue (Id : Job_Id);

      --  A worker takes the next pending job. Blocks until one is available or
      --  the executor is stopping. Stop is True (and Id is 0) when the worker
      --  should exit.
      entry Take (Id : out Job_Count; Stop : out Boolean);

      --  Settle a slot terminal after the worker ran the submission.
      procedure Complete (Id : Job_Id; Final : Terminal_State);

      --  Whether cancellation was requested for a running job (polled by the
      --  worker's cancellation token through the submission context).
      function Cancel_Requested (Id : Job_Id) return Boolean;

      --  Request cancellation. Was_Queued is True when the job was still pending
      --  and has now been dequeued + settled Cancelled (its owner must free the
      --  message); for a running job the cancel flag is set instead.
      procedure Cancel (Id : Job_Id; Was_Queued : out Boolean);

      --  Free a terminal slot.
      procedure Release (Id : Job_Id);

      --  Begin shutdown: stop accepting, dequeue + settle every pending job
      --  Cancelled (returned in To_Free for the caller to free their messages),
      --  optionally flag running jobs to cancel, and unblock idle workers.
      procedure Begin_Stop
        (Cancel_In_Flight : Boolean; To_Free : out Bool_Array);

      --  Status queries.
      function State (Id : Job_Id) return Handle_State;
      function Queued_Count return Natural;
      function Is_Stopped return Boolean;

      --  Blocking wait for a terminal state (per slot).
      entry Await_Terminal (Job_Id);

   private
      Cap_Queue : Positive := 32;
      Run       : Run_State := Running_State;

      Slot_State : Slot_State_Array := [others => Cancelled];
      In_Use     : Bool_Array := [others => False];
      Cancel_Req : Bool_Array := [others => False];

      Ready      : Ready_Ring := [others => 0];
      R_Head     : Positive := 1;
      R_Tail     : Positive := 1;
      Pending_N  : Natural := 0;
      Used_N     : Natural := 0;
   end Coordinator;

   ---------------------------------------------------------------------------
   --  Worker lifecycle barrier (mirrors jobs_runtime.Control)
   ---------------------------------------------------------------------------

   protected type Worker_Barrier is
      procedure Register (N : Natural);
      procedure Note_Stopped;
      entry Await_All_Stopped;
   private
      Active      : Natural := 0;
      Any_Started : Boolean := False;
   end Worker_Barrier;

   ---------------------------------------------------------------------------
   --  Shared state reached by the workers through an access discriminant
   ---------------------------------------------------------------------------

   type Shared_State is limited record
      Coord   : Coordinator;
      Barrier : Worker_Barrier;
      Jobs    : Job_Array;
      Results : Result_Array;
   end record;

   type State_Ref is access all Shared_State;

   task type Worker (Env : access Shared_State);
   type Worker_Access is access all Worker;
   type Worker_Pool is array (1 .. Max_Async_Workers) of Worker_Access;

   --  The heavy per-slot arrays live on the heap (allocated on Start), so an
   --  Executor object is small and the bounded registry does not sit on the
   --  caller's stack. Handles hold the same State_Ref, so they stay valid for
   --  the executor's life.
   type Executor is limited record
      Shared  : State_Ref := null;
      Pool    : Worker_Pool := [others => null];
      Count   : Natural := 0;
      Started : Boolean := False;
   end record;

   ---------------------------------------------------------------------------
   --  Handle
   ---------------------------------------------------------------------------

   type Submission_Handle is record
      Env : State_Ref := null;
      Id  : Job_Count := 0;
   end record;

   No_Handle : constant Submission_Handle := (Env => null, Id => 0);

end Smtplib.Async;
