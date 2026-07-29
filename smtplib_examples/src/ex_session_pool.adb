--  ex_session_pool -- drive a bounded connection pool of reusable sessions.
--  Configure a pool against an injected monotonic clock, then check a session
--  out for a connection class (the pool key derived from the configuration) and
--  check it back in. A returned reusable session is kept warm for the next
--  checkout; a desynchronized one is closed. Whether a session is actually
--  REUSED needs a live server (opt-in-live), so here the offline checkout
--  reports Open_Failed and the example shows the checkout inspection path and
--  deterministic shutdown.
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Network;
with Smtplib.Pools;

with Support;                 use Support;

procedure Ex_Session_Pool is
   package Pl renames Smtplib.Pools;
   use type Pl.Checkout_Status;

   --  A trivial monotonic clock for idle-expiry / max-age accounting. A real
   --  deployment injects an OS monotonic clock; nothing here advances time.
   type Zero_Clock is limited new Clk.Monotonic_Clock with null record;
   overriding function Now
     (Clock : Zero_Clock) return Smtplib.Network.Monotonic_Instant;
   overriding function Now
     (Clock : Zero_Clock) return Smtplib.Network.Monotonic_Instant
   is
      pragma Unreferenced (Clock);
   begin
      return Smtplib.Network.Epoch;
   end Now;

   Zclk : aliased Zero_Clock;
   Pool : aliased Pl.Session_Pool;
   Rslv : aliased Offline_Resolver;
   Cnr  : aliased Offline_Connector;
   Ctx  : Clk.Operation_Context;
   L    : Pl.Session_Lease;
   St   : Pl.Checkout_Status;
begin
   Heading ("session pool (opt-in-live)");

   Pl.Configure (Pool, Zclk'Unchecked_Access, Total_Cap => 4, Per_Key_Cap => 2);

   declare
      Bld : Cfg.Configuration_Builder :=
        Cfg.Starttls_Submission ("smtp.example.com", "client.example");
      CR  : Cfg.Configuration_Result;
   begin
      --  Enable config-level pooling (bounded reuse is on by default).
      Cfg.Set_Pool (Bld, (Enabled => True, Shared => True));
      Cfg.Set_Runtime (Bld, Offline_Runtime (Rslv'Access, Cnr'Access));
      CR := Cfg.Finalize (Bld);
      if not Cfg.Is_Success (CR) then
         Put_Line ("  configuration did not finalize");
         Pl.Shutdown (Pool);
         return;
      end if;

      --  Two checkouts of the same configuration share a pool key, so a warm
      --  session from the first could serve the second (on a live server).
      Put_Line ("  pool key derived from the immutable configuration (no secret)");
      Pl.Checkout (Pool, Cfg.Value (CR), Ctx, L, St);
      Put_Line ("  checkout status: " & St'Image);
      if St = Pl.Checked_Out then
         Put_Line ("  reused idle    : " & Boolean'Image (Pl.Reused (L)));
         Pl.Checkin (Pool, L);
      else
         Put_Line
           ("  (offline: no live server to open; a live run yields "
            & Pl.Checked_Out'Image & ")");
      end if;

      Put_Line ("  idle / total   :"
                & Natural'Image (Pl.Idle_Count (Pool))
                & " /" & Natural'Image (Pl.Total_Count (Pool)));
   end;

   --  Deterministic shutdown: closes idle sessions, refuses new checkouts.
   Pl.Shutdown (Pool);
   Put_Line ("  shut down      : " & Boolean'Image (Pl.Is_Shut_Down (Pool)));
   Acceptance_Vs_Delivery;
end Ex_Session_Pool;
