--  Manual_Clocks -- deterministic test doubles for the network clock and
--  cancellation abstractions.
--
--  A Manual_Clock is a Monotonic_Clock whose reading only ever moves when the
--  test advances it, so timeouts are exercised without any wall-clock waiting or
--  tasking: the test controls the passage of time explicitly. A Manual_Token is
--  a Cancellation_Token the test can trip on demand. Both are used through the
--  network interfaces exactly as a real backend would use a real clock and a
--  real cancel signal.
--
--  A Real_Time_Clock, by contrast, reads actual monotonic wall time
--  (Ada.Real_Time), for the few tests that must exercise a deadline elapsing in
--  real time while a task is genuinely blocked (a blocked pool checkout).
private with Ada.Real_Time;
with Smtplib.Network;
with Smtplib.Network.Clocks;

package Manual_Clocks is

   package Net renames Smtplib.Network;
   package Clk renames Smtplib.Network.Clocks;

   ---------------------------------------------------------------------------
   --  Manual clock
   ---------------------------------------------------------------------------

   --  A monotonic clock that starts at Epoch and advances only when told to.
   type Manual_Clock is new Clk.Monotonic_Clock with private;

   --  A fresh clock reading Epoch.
   --  @return The new clock.
   function Create return Manual_Clock;

   --  The current reading (dispatching implementation of Monotonic_Clock).
   --  @param Clock The clock to read.
   --  @return The current instant.
   overriding function Now
     (Clock : Manual_Clock) return Net.Monotonic_Instant;

   --  Move the clock forward by a non-negative span.
   --  @param Clock The clock, advanced in place.
   --  @param Span The span to add (never negative, so time never goes back).
   procedure Advance (Clock : in out Manual_Clock; Span : Duration)
     with Pre => Span >= 0.0;

   ---------------------------------------------------------------------------
   --  Manual cancellation token
   ---------------------------------------------------------------------------

   --  A cancellation token the test trips explicitly.
   type Manual_Token is new Clk.Cancellation_Token with private;

   --  A fresh, untripped token.
   --  @return The new token.
   function Create_Token return Manual_Token;

   --  Whether cancellation has been requested (dispatching implementation).
   --  @param Token The token to check.
   --  @return True once Request_Cancel has been called.
   overriding function Is_Cancelled (Token : Manual_Token) return Boolean;

   --  Request cancellation. Idempotent.
   --  @param Token The token, tripped in place.
   procedure Request_Cancel (Token : in out Manual_Token);

   ---------------------------------------------------------------------------
   --  Real-time clock
   ---------------------------------------------------------------------------

   --  A monotonic clock reading actual elapsed wall time from its creation,
   --  used to drive a real (bounded) deadline for a genuinely blocked wait.
   type Real_Time_Clock is new Clk.Monotonic_Clock with private;

   --  A fresh real-time clock reading Epoch now (its readings grow with real
   --  elapsed time thereafter).
   --  @return The new clock.
   function Create_Real_Time return Real_Time_Clock;

   --  The current reading: the real time elapsed since creation, as an instant
   --  offset from Epoch.
   --  @param Clock The clock to read.
   --  @return The instant now.
   overriding function Now
     (Clock : Real_Time_Clock) return Net.Monotonic_Instant;

private

   type Manual_Clock is new Clk.Monotonic_Clock with record
      Current : Net.Monotonic_Instant := Net.Epoch;
   end record;

   type Manual_Token is new Clk.Cancellation_Token with record
      Cancelled : Boolean := False;
   end record;

   type Real_Time_Clock is new Clk.Monotonic_Clock with record
      Start : Ada.Real_Time.Time := Ada.Real_Time.Clock;
   end record;

   overriding function Now
     (Clock : Manual_Clock) return Net.Monotonic_Instant is (Clock.Current);

   overriding function Is_Cancelled (Token : Manual_Token) return Boolean is
     (Token.Cancelled);

end Manual_Clocks;
