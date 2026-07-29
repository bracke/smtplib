--  Smtplib.Pools -- a bounded, protected-object connection pool of reusable SMTP
--  sessions (section 39). This is one of only two units in the library that use
--  native Ada tasking (the other is Smtplib.Async); everything else stays a
--  task-free value world.
--
--  TASK-SAFETY (section 47). A Session_Pool is a PROTECTED CONCURRENT type: its
--  bookkeeping (the idle set, the lease counts, the FIFO waiter queue, the run
--  state) is guarded by a single protected object, so any number of tasks may
--  call Checkout / Checkin / Shutdown concurrently. A Session_Lease is an
--  EXCLUSIVE-OWNER value: the pool hands each pooled session to exactly one lease
--  at a time and never to two tasks at once (invariant POOL-002), and the leasing
--  task is the only one that operates the underlying Session while it is checked
--  out. The Session objects themselves live in the pool (never copied -- Session
--  is limited) and are reached, while leased, only through the owning lease.
--
--  WHAT IS POOLED. A pooled session is REUSABLE only when the Phase-15 reuse
--  classification says so: after every return the session is re-classified and a
--  Must_Reconnect / desynchronized / closed session is CLOSED, never re-idled
--  (invariant POOL-001). Idle sessions also expire: a session idle longer than
--  Max_Idle, or older than Max_Age, is retired on the next checkout rather than
--  handed out. Expiry is evaluated against an injected monotonic clock (a real
--  clock in production, a Manual_Clock in tests), so it is fully deterministic.
--
--  THE POOL KEY. Two checkouts share a pooled session only when their full pool
--  key matches. The key captures every security- and protocol-relevant
--  connection property -- host, port, connection security, EHLO identity, TLS
--  server name, TLS verification posture and minimum version, STARTTLS policy,
--  proxy identity (kind/host/port), and whether automatic authentication is in
--  effect -- and NEVER a secret (no password, token, or credential ever enters
--  the key). It is derived from the immutable Client_Configuration.
--
--  DETERMINISTIC SHUTDOWN. Shutdown closes every idle session, refuses all new
--  checkouts, releases every blocked waiter with Pool_Closed, and waits (on a
--  protected barrier, never a busy-wait or an unsafe abort) for the outstanding
--  leases to return. No session is leaked and no task is aborted.
--
--  NO BLOCKING INSIDE THE PROTECTED OBJECT. Opening a session is a blocking
--  network operation, so it is NEVER performed inside the protected object: the
--  protected object only reserves a slot (quick bookkeeping) and the leasing task
--  performs the actual Sessions.Open on that reserved slot outside the lock,
--  exactly as jobs_runtime runs a handler outside its repository gate.
with Smtplib.Configuration;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Sessions;
with Smtplib.Text;

package Smtplib.Pools is

   package Cfg renames Smtplib.Configuration;
   package Net renames Smtplib.Network;
   package Clocks renames Smtplib.Network.Clocks;
   package Sess renames Smtplib.Sessions;

   ---------------------------------------------------------------------------
   --  Compile-time ceilings (invariant CORE-003)
   ---------------------------------------------------------------------------

   --  The largest number of sessions any pool can hold, and the largest number
   --  of tasks that can be queued waiting for a slot. Both are fixed at compile
   --  time; a configured cap is clamped to these.
   Max_Pool_Slots   : constant := 16;
   Max_Pool_Waiters : constant := 16;

   ---------------------------------------------------------------------------
   --  Pool key (section 39) -- NO secrets
   ---------------------------------------------------------------------------

   --  The identity two checkouts must share to reuse a pooled session. It is a
   --  canonical rendering of the security- and protocol-relevant connection
   --  properties and contains NO secret. Compared by value.
   type Pool_Key is private;

   --  Derive the pool key from a client configuration.
   --  @param Config The immutable client configuration.
   --  @return The non-secret pool key.
   function Key_Of (Config : Cfg.Client_Configuration) return Pool_Key;

   --  Whether two keys identify the same reusable connection class.
   overriding function "=" (Left, Right : Pool_Key) return Boolean;

   ---------------------------------------------------------------------------
   --  The pool
   ---------------------------------------------------------------------------

   --  A named reference to the injected monotonic clock. Named (rather than an
   --  access parameter) so the pool can hold it in a component; the caller
   --  supplies it with 'Unchecked_Access and guarantees the pool does not outlive
   --  the clock.
   type Clock_Access is access constant Clocks.Monotonic_Clock'Class;

   --  A bounded pool of reusable sessions. Limited: it owns the sessions and is
   --  never copied. Protected concurrent (see the package comment).
   type Session_Pool is limited private;

   --  Configure a pool in place. Starts no session. The clock is the monotonic
   --  clock idle-expiry and max-age are measured against (a Manual_Clock in
   --  tests). Total_Cap and Per_Key_Cap bound the sessions overall and per key;
   --  both are clamped to Max_Pool_Slots. Max_Idle retires a session idle longer
   --  than that span; Max_Age retires a session older than that span.
   --  @param Pool The pool, configured in place.
   --  @param Clock The injected monotonic clock (shared, live).
   --  @param Total_Cap The maximum sessions overall (clamped to Max_Pool_Slots).
   --  @param Per_Key_Cap The maximum sessions per key (clamped to Total_Cap).
   --  @param Max_Idle The maximum idle span before a session is retired.
   --  @param Max_Age The maximum total age before a session is retired.
   procedure Configure
     (Pool        : in out Session_Pool;
      Clock       : not null Clock_Access;
      Total_Cap   : Positive := 8;
      Per_Key_Cap : Positive := 4;
      Max_Idle    : Duration := 60.0;
      Max_Age     : Duration := 600.0);

   ---------------------------------------------------------------------------
   --  Lease
   ---------------------------------------------------------------------------

   --  An exclusive lease on a pooled session. Limited: exactly one owner. While
   --  held, the leasing task is the only one that operates the session; the pool
   --  never hands the same session to another task (invariant POOL-002).
   type Session_Lease is limited private;

   --  The outcome of a checkout.
   type Checkout_Status is
     (Checked_Out,           --  a session was leased; the lease is valid
      Open_Failed,           --  a fresh session could not be opened
      Timed_Out,             --  the checkout deadline had already passed
      Cancelled,             --  the checkout was cancelled before it completed
      Pool_Closed,           --  the pool is shutting down; no new checkouts
      Capacity_Unavailable); --  the waiter table is full; cannot even queue

   --  Whether a checkout succeeded and the lease may be used.
   function Is_Valid (Lease : Session_Lease) return Boolean;

   --  The leased session, for the transaction engine to drive. Only valid on a
   --  Checked_Out lease. The reference is owned by the pool and stays live until
   --  the lease is checked in; the leasing task is its sole operator.
   --  @param Lease The valid lease.
   --  @return The exclusive session reference.
   function Session_Ref
     (Lease : Session_Lease) return not null access Sess.Session
     with Pre => Is_Valid (Lease);

   --  Whether the leased session was reused from the idle set (True) rather than
   --  freshly opened (False). Only meaningful on a Checked_Out lease.
   function Reused (Lease : Session_Lease) return Boolean;

   --  The one-based pool slot backing the lease (stable identity for tests).
   function Slot_Of (Lease : Session_Lease) return Natural;

   ---------------------------------------------------------------------------
   --  Checkout / checkin
   ---------------------------------------------------------------------------

   --  Lease a session for Config's connection class. Reuses a verified-reusable,
   --  unexpired idle session with a matching key when one exists; otherwise opens
   --  a fresh session (outside the protected object) if capacity allows; if the
   --  key or the pool is at capacity, blocks in FIFO order until a session
   --  returns, the deadline elapses, cancellation is requested, or the pool shuts
   --  down. The deadline and cancellation are honoured both BEFORE blocking (an
   --  already-expired deadline or tripped token returns immediately without
   --  opening anything) AND WHILE blocked: a queued waiter waits on the grant
   --  barrier in bounded real-time slices, re-checking the deadline and token
   --  between slices, and returns Timed_Out or Cancelled -- cleanly removing
   --  itself from the FIFO queue -- if either fires first. The injected clock
   --  governs idle-expiry / max-age; the blocked-wait bound uses real time.
   --  @param Pool The pool.
   --  @param Config The client configuration (its key selects the class; a fresh
   --     open uses its session config and backends).
   --  @param Context The deadline, cancellation, clock, and limits for the open.
   --  @param Lease The lease (valid only when Status is Checked_Out).
   --  @param Status The checkout outcome.
   --  The pool must be an aliased object: a lease holds a reference back to it,
   --  so the pool must outlive its leases (a Checkout .. Checkin window).
   procedure Checkout
     (Pool    : aliased in out Session_Pool;
      Config  : Cfg.Client_Configuration;
      Context : Clocks.Operation_Context;
      Lease   : out Session_Lease;
      Status  : out Checkout_Status);

   --  Return a leased session to the pool. The session is re-classified for
   --  reuse: a verified-reusable session re-enters the idle set; any other
   --  (Must_Reconnect / desynchronized / closed) session is closed and its slot
   --  freed (invariant POOL-001). Either way a blocked waiter is then granted in
   --  FIFO order. Idempotent on an already-returned or invalid lease.
   --  @param Pool The pool.
   --  @param Lease The lease to return (invalidated in place).
   procedure Checkin (Pool : in out Session_Pool; Lease : in out Session_Lease);

   ---------------------------------------------------------------------------
   --  Shutdown (deterministic)
   ---------------------------------------------------------------------------

   --  Refuse new checkouts, close every idle session, release every blocked
   --  waiter with Pool_Closed, and wait on a barrier for the outstanding leases
   --  to be checked in. No session is leaked and no task is aborted. Idempotent.
   --  @param Pool The pool to shut down.
   procedure Shutdown (Pool : in out Session_Pool);

   ---------------------------------------------------------------------------
   --  Inspection (task-safe queries, for operators and tests)
   ---------------------------------------------------------------------------

   --  How many sessions are currently idle (available for reuse).
   function Idle_Count (Pool : Session_Pool) return Natural;

   --  How many sessions are currently leased out.
   function Leased_Count (Pool : Session_Pool) return Natural;

   --  How many sessions the pool holds in total (idle + leased + reserving).
   function Total_Count (Pool : Session_Pool) return Natural;

   --  How many sessions the pool holds for a given key.
   function Key_Count (Pool : Session_Pool; Key : Pool_Key) return Natural;

   --  How many tasks are currently blocked waiting for a slot.
   function Waiter_Count (Pool : Session_Pool) return Natural;

   --  Whether the pool has been shut down.
   function Is_Shut_Down (Pool : Session_Pool) return Boolean;

   --  Block until at least N tasks are queued waiting for a slot. This is an
   --  explicit-synchronization aid for concurrency tests -- it waits on a
   --  protected barrier (never a sleep or a busy-wait) so a test can deposit two
   --  waiters and then act with certainty, asserting on state rather than timing.
   --  @param Pool The pool.
   --  @param N The waiter count to wait for.
   procedure Await_Waiters (Pool : in out Session_Pool; N : Natural);

private

   ---------------------------------------------------------------------------
   --  Pool key
   ---------------------------------------------------------------------------

   Max_Key_Length : constant := 1_200;
   package Key_Text is new Smtplib.Text.Bounded (Max_Key_Length);

   type Pool_Key is record
      Text : Key_Text.Bounded_String := Key_Text.Empty;
   end record;

   overriding function "=" (Left, Right : Pool_Key) return Boolean is
     (Key_Text."=" (Left.Text, Right.Text));

   ---------------------------------------------------------------------------
   --  Slots -- the session store. Each slot's Session bytes are touched only by
   --  the slot's current owner (the reserving / leasing task); the protected
   --  object never touches a Session, only the bookkeeping mirror below.
   ---------------------------------------------------------------------------

   subtype Slot_Index is Positive range 1 .. Max_Pool_Slots;
   subtype Slot_Count is Natural range 0 .. Max_Pool_Slots;

   type Slot is limited record
      The_Session : aliased Sess.Session;
   end record;

   type Slot_Array is array (Slot_Index) of Slot;
   type Slot_Bool_Array is array (Slot_Index) of Boolean;

   ---------------------------------------------------------------------------
   --  Bookkeeping mirror (held inside the protected object)
   ---------------------------------------------------------------------------

   --  The lifecycle of a slot from the pool's bookkeeping point of view.
   type Slot_State is
     (Empty,      --  unused; no session
      Reserving,  --  reserved by a task that is opening a fresh session
      Idle,       --  holds a verified-reusable session available for reuse
      Leased);    --  handed to a lease; exactly one owner

   type Meta_Record is record
      State      : Slot_State := Empty;
      Key        : Pool_Key;
      Has_Key    : Boolean := False;
      Created_At : Net.Monotonic_Instant := Net.Epoch;
      Idle_Since : Net.Monotonic_Instant := Net.Epoch;
   end record;

   type Meta_Array is array (Slot_Index) of Meta_Record;

   ---------------------------------------------------------------------------
   --  Reservation decision (shared by a direct caller and a granted waiter)
   ---------------------------------------------------------------------------

   type Reserve_Kind is
     (Reserve_Reuse,    --  reuse the idle session in Slot (already marked Leased)
      Reserve_Open,     --  open a fresh session in the reserved (Empty) Slot
      Reserve_Reopen,   --  close the retired session in Slot, then open fresh
      Reserve_Wait,     --  no capacity now; the caller must queue
      Reserve_Closed);  --  the pool is shut down

   type Reserve_Result is record
      Kind : Reserve_Kind := Reserve_Wait;
      Slot : Slot_Count   := 0;
   end record;

   ---------------------------------------------------------------------------
   --  Waiter tickets -- a FIFO grant queue realized with an entry family
   ---------------------------------------------------------------------------

   subtype Waiter_Id is Positive range 1 .. Max_Pool_Waiters;

   type Reserve_Array is array (Waiter_Id) of Reserve_Result;
   type Waiter_Bool_Array is array (Waiter_Id) of Boolean;
   type Waiter_Key_Array is array (Waiter_Id) of Pool_Key;
   type Waiter_Seq_Array is array (Waiter_Id) of Natural;

   type Run_State is (Open_State, Closed_State);

   ---------------------------------------------------------------------------
   --  The protected control object -- all pool bookkeeping lives here
   ---------------------------------------------------------------------------

   protected type Control is

      procedure Configure
        (Total_Cap   : Positive;
         Per_Key_Cap : Positive;
         Max_Idle    : Duration;
         Max_Age     : Duration);

      --  Nonblocking reservation for a direct caller. Now is read from the
      --  injected clock by the caller and passed in, so no clock call happens
      --  inside the lock. Refuses to jump ahead of queued waiters (FIFO).
      procedure Try_Reserve
        (Key    : Pool_Key;
         Now    : Net.Monotonic_Instant;
         Result : out Reserve_Result);

      --  Register a FIFO waiter for Key. Ok is False only when the waiter table
      --  is full. When the pool is already closed the waiter is granted Closed
      --  immediately.
      procedure Begin_Wait (Key : Pool_Key; Id : out Waiter_Id; Ok : out Boolean);

      --  The reservation a granted waiter was handed.
      function Grant_Of (Id : Waiter_Id) return Reserve_Result;

      --  Free a waiter id after its grant has been consumed.
      procedure End_Wait (Id : Waiter_Id);

      --  Abandon a waiter that timed out or was cancelled while blocked. If a
      --  grant landed concurrently (Was_Granted True) it is returned so the
      --  caller honours it (a slot is already reserved); otherwise the waiter is
      --  removed cleanly from the FIFO queue so it neither leaks a queue slot nor
      --  later steals a grant. Either way the waiter id is freed.
      procedure Abandon_Wait
        (Id : Waiter_Id; Grant : out Reserve_Result; Was_Granted : out Boolean);

      --  The FIFO grant barrier: releases one waiter once it has been granted.
      entry Await_Grant (Waiter_Id);

      --  Confirm a reserved slot after the caller opened it. Reusable is the
      --  reuse classification of the freshly opened session. Leased is True when
      --  the slot became the caller's lease; when False (open failed or the pool
      --  closed mid-open) the slot was freed and the caller must close it.
      procedure Confirm_Open
        (Slot        : Slot_Index;
         Now         : Net.Monotonic_Instant;
         Reusable    : Boolean;
         Became_Lease : out Boolean);

      --  Return a leased slot. Reusable re-idles it (unless the pool is closing);
      --  otherwise it is freed. Close_Session tells the caller to close the
      --  underlying session. A waiter is then granted in FIFO order.
      procedure Release
        (Slot          : Slot_Index;
         Now           : Net.Monotonic_Instant;
         Reusable      : Boolean;
         Close_Session : out Boolean);

      --  Begin shutdown: refuse checkouts, mark every idle slot for the caller to
      --  close, release every blocked waiter with a Closed grant.
      procedure Begin_Shutdown (To_Close : out Slot_Bool_Array);

      --  The shutdown barrier: opens when no slot is Leased or Reserving.
      entry Await_Quiescent;

      --  Queries.
      function Idle_Count return Natural;
      function Leased_Count return Natural;
      function Total_Count return Natural;
      function Waiter_Count return Natural;
      function Key_Count (Key : Pool_Key) return Natural;
      function Is_Closed return Boolean;

      --  Test synchronization: set the awaited waiter count and wait for it.
      procedure Set_Await_Target (N : Natural);
      entry Waiters_Reached;

   private
      --  The reservation core, shared by Try_Reserve and the grant logic.
      procedure Attempt
        (Key    : Pool_Key;
         Now    : Net.Monotonic_Instant;
         Result : out Reserve_Result);

      --  Grant the oldest ungranted waiter that can now be served, if any.
      procedure Grant_Head (Now : Net.Monotonic_Instant);

      function Expired (I : Slot_Index; Now : Net.Monotonic_Instant) return Boolean;

      Cap_Total   : Positive := 8;
      Cap_Per_Key : Positive := 4;
      Idle_Span   : Duration := 60.0;
      Age_Span    : Duration := 600.0;
      Run         : Run_State := Open_State;

      Meta        : Meta_Array;
      Idle_N      : Slot_Count := 0;
      Leased_N    : Slot_Count := 0;
      Reserving_N : Slot_Count := 0;

      Grants       : Reserve_Array;
      Granted      : Waiter_Bool_Array := [others => False];
      In_Use       : Waiter_Bool_Array := [others => False];
      W_Key        : Waiter_Key_Array;
      W_Seq        : Waiter_Seq_Array := [others => 0];
      Waiting_N    : Natural := 0;   --  announced, not yet granted
      Seq_Counter  : Natural := 0;
      Await_Target : Natural := 0;
   end Control;

   ---------------------------------------------------------------------------
   --  The pool
   ---------------------------------------------------------------------------

   type Session_Pool is limited record
      Ctrl  : Control;
      Slots : Slot_Array;
      Clock : Clock_Access := null;
   end record;

   ---------------------------------------------------------------------------
   --  Lease
   ---------------------------------------------------------------------------

   type Pool_Ref is access all Session_Pool;

   type Session_Lease is limited record
      Pool     : Pool_Ref := null;
      Slot     : Slot_Count := 0;
      Valid    : Boolean := False;
      Was_Reused : Boolean := False;
   end record;

   function Is_Valid (Lease : Session_Lease) return Boolean is (Lease.Valid);
   function Reused (Lease : Session_Lease) return Boolean is (Lease.Was_Reused);
   function Slot_Of (Lease : Session_Lease) return Natural is (Lease.Slot);

end Smtplib.Pools;
