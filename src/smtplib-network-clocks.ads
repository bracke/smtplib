--  Smtplib.Network.Clocks -- the monotonic clock and cancellation abstractions,
--  and the operation context that bundles them with a deadline and limits
--  (sections 14 and 36).
--
--  A Monotonic_Clock is the sole source of Monotonic_Instant values; a deadline
--  is derived from an instant it produces, so every network deadline is
--  monotonic by construction (invariant NET-002). A Cancellation_Token is a
--  checkable cancel signal: library code only ever asks whether cancellation was
--  requested; who requests it (a caller, a supervising task, a test) is the
--  token implementation's concern. Both are limited interfaces with no state of
--  their own, so this package introduces no global mutable state.
--
--  The Operation_Context gathers the four things every blocking network step
--  needs -- the clock, the deadline, the cancellation token, and the resource
--  limits -- into one value passed down the call chain. It holds the clock and
--  token by reference (they are shared, live objects) and the deadline and
--  limits by value.
with Smtplib.Limits;
with Smtplib.Reporting;

package Smtplib.Network.Clocks is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Monotonic clock
   ---------------------------------------------------------------------------

   --  A source of monotonic time. Reading it never moves backwards. The
   --  concrete clock (a real OS monotonic clock, or a test's manual clock) is
   --  provided by an implementer of this interface.
   type Monotonic_Clock is limited interface;

   --  The current monotonic instant.
   --  @param Clock The clock to read.
   --  @return The instant now, never earlier than any previous reading.
   function Now (Clock : Monotonic_Clock) return Monotonic_Instant is abstract;

   --  A deadline that is Span from the clock's current instant.
   --  @param Clock The clock to read.
   --  @param Span The non-negative span until the deadline.
   --  @return A bounded deadline at Now (Clock) + Span.
   function Deadline_After
     (Clock : Monotonic_Clock'Class; Span : Duration) return Deadline
     with Pre => Span >= 0.0;

   ---------------------------------------------------------------------------
   --  Cancellation
   ---------------------------------------------------------------------------

   --  A checkable cancellation signal. Library code consults it at every
   --  blocking boundary; a tripped token means the caller has asked the
   --  operation to stop. The means of tripping it belongs to the implementer.
   type Cancellation_Token is limited interface;

   --  Whether cancellation has been requested.
   --  @param Token The token to check.
   --  @return True once cancellation was requested.
   function Is_Cancelled (Token : Cancellation_Token) return Boolean
     is abstract;

   ---------------------------------------------------------------------------
   --  Operation context
   ---------------------------------------------------------------------------

   --  The ambient inputs of one blocking network operation: the clock to read
   --  time from, the deadline by which it must finish, the cancellation token
   --  to honour, and the resource limits that bound it. The clock and token are
   --  held by reference (they are shared, live objects); a null reference means
   --  that facility is not in effect for the operation. The references are
   --  anonymous so a caller may attach clocks and tokens of any lifetime that
   --  outlives the context, including stack-local test doubles.
   type Operation_Context is record
      Clock    : access constant Monotonic_Clock'Class    := null;
      Cancel   : access constant Cancellation_Token'Class  := null;
      Timeout  : Deadline                                  := No_Deadline;
      Limits   : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults;
      --  The diagnostic + progress emission channel, or null when no sink was
      --  injected. Held by reference: the orchestration layers reach the one
      --  reporter the submission owns, so its disabled flags and warnings
      --  persist across every derived phase context (invariants DIAG-001/002).
      Reporter : access Smtplib.Reporting.Reporter := null;
   end record;

   --  Build an operation context. Provided as a function so a caller can attach
   --  stack-local clocks and tokens through access parameters (whose dynamic
   --  accessibility permits it) rather than assigning to the anonymous-access
   --  components directly.
   --  @param Clock The monotonic clock, or null.
   --  @param Cancel The cancellation token, or null.
   --  @param Timeout The operation deadline.
   --  @param Limits The resource limits in effect.
   --  @return The assembled context.
   function Make_Context
     (Clock   : access constant Monotonic_Clock'Class := null;
      Cancel  : access constant Cancellation_Token'Class := null;
      Timeout : Deadline := No_Deadline;
      Limits  : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults) return Operation_Context;

   --  Return a copy of Context with a diagnostic + progress reporter attached.
   --  Provided as a function taking an access parameter so a submission may
   --  attach a stack-local reporter (whose dynamic accessibility permits it).
   --  The clock, cancellation token, deadline, and limits are preserved.
   --  @param Context The base operation context.
   --  @param Reporter The emission channel, or null.
   --  @return The context with the reporter attached.
   function With_Reporter
     (Context  : Operation_Context;
      Reporter : access Smtplib.Reporting.Reporter) return Operation_Context;

   --  Whether the context's cancellation token is present and tripped.
   --  @param Context The operation context.
   --  @return True when a token is attached and it reports cancelled.
   function Cancel_Requested (Context : Operation_Context) return Boolean;

   --  Whether the context's deadline has passed, read through its clock. A
   --  context with no clock or an unbounded deadline never reports expired.
   --  @param Context The operation context.
   --  @return True when a clock is attached and the deadline is expired.
   function Deadline_Reached (Context : Operation_Context) return Boolean;

end Smtplib.Network.Clocks;
