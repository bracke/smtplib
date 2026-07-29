--  Smtplib.Pools (body) -- the protected pool control, the reservation core, the
--  FIFO waiter grant queue, and the deterministic shutdown barrier. The Session
--  objects are opened and closed OUTSIDE the protected object; the protected
--  object only moves bookkeeping between Empty / Reserving / Idle / Leased.
with Smtplib.Proxies;
with Smtplib.Tls;

package body Smtplib.Pools is

   package Px renames Smtplib.Proxies;

   ---------------------------------------------------------------------------
   --  Pool key derivation (NO secrets)
   ---------------------------------------------------------------------------

   function Key_Of (Config : Cfg.Client_Configuration) return Pool_Key is
      E    : constant Net.Endpoint := Cfg.Endpoint (Config);
      Tls  : constant Smtplib.Tls.Tls_Settings := Cfg.Tls_Settings (Config);
      Prox : constant Px.Proxy_Settings := Cfg.Proxy (Config);
      Sep  : constant String := Character'Val (31) & "";  --  unit separator
      Text : constant String :=
        "h="  & Net.Host_Image (Net.Endpoint_Host (E)) & Sep
        & "p=" & Net.Endpoint_Port (E)'Image & Sep
        & "s=" & Net.Endpoint_Security (E)'Image & Sep
        & "e=" & Net.Ehlo_Image (Net.Endpoint_Ehlo (E)) & Sep
        & "n=" & Net.Endpoint_Tls_Server_Name (E) & Sep
        & "vp=" & Smtplib.Tls.Verifies_Peer (Tls)'Image & Sep
        & "vh=" & Smtplib.Tls.Verifies_Hostname (Tls)'Image & Sep
        & "mv=" & Smtplib.Tls.Min_Version (Tls)'Image & Sep
        & "st=" & Cfg.Starttls_Policy (Config)'Image & Sep
        & "xk=" & Px.Kind (Prox)'Image & Sep
        & "xh=" & Px.Host (Prox) & Sep
        & "xp=" & Px.Port (Prox)'Image & Sep
        & "au=" & Cfg.Auto_Authenticate (Config)'Image;
   begin
      return (Text => Key_Text.Clamp (Text));
   end Key_Of;

   ---------------------------------------------------------------------------
   --  Control
   ---------------------------------------------------------------------------

   protected body Control is

      function Expired
        (I : Slot_Index; Now : Net.Monotonic_Instant) return Boolean is
        (Net.Elapsed (Meta (I).Created_At, Now) > Age_Span
         or else Net.Elapsed (Meta (I).Idle_Since, Now) > Idle_Span);

      function Total_Held return Natural is (Idle_N + Leased_N + Reserving_N);

      function Key_Held (Key : Pool_Key) return Natural is
         N : Natural := 0;
      begin
         for I in Slot_Index loop
            if Meta (I).State /= Empty and then Meta (I).Has_Key
              and then Meta (I).Key = Key
            then
               N := N + 1;
            end if;
         end loop;
         return N;
      end Key_Held;

      procedure Configure
        (Total_Cap   : Positive;
         Per_Key_Cap : Positive;
         Max_Idle    : Duration;
         Max_Age     : Duration)
      is
      begin
         Cap_Total   := Positive'Min (Total_Cap, Max_Pool_Slots);
         Cap_Per_Key := Positive'Min (Per_Key_Cap, Cap_Total);
         Idle_Span   := Max_Idle;
         Age_Span    := Max_Age;
      end Configure;

      procedure Attempt
        (Key    : Pool_Key;
         Now    : Net.Monotonic_Instant;
         Result : out Reserve_Result)
      is
         Best_Reuse    : Slot_Count := 0;
         Expired_Match : Slot_Count := 0;
         Empty_Slot    : Slot_Count := 0;
         Expired_Any   : Slot_Count := 0;
      begin
         for I in Slot_Index loop
            case Meta (I).State is
               when Idle =>
                  if Meta (I).Has_Key and then Meta (I).Key = Key then
                     if Expired (I, Now) then
                        if Expired_Match = 0 then
                           Expired_Match := I;
                        end if;
                     else
                        Best_Reuse := I;
                        exit;
                     end if;
                  elsif Expired (I, Now) and then Expired_Any = 0 then
                     Expired_Any := I;
                  end if;
               when Empty =>
                  if Empty_Slot = 0 then
                     Empty_Slot := I;
                  end if;
               when others =>
                  null;
            end case;
         end loop;

         if Best_Reuse /= 0 then
            Meta (Best_Reuse).State := Leased;
            Idle_N   := Idle_N - 1;
            Leased_N := Leased_N + 1;
            Result := (Reserve_Reuse, Best_Reuse);
            return;
         end if;

         if Expired_Match /= 0 then
            Meta (Expired_Match).State := Reserving;
            Idle_N      := Idle_N - 1;
            Reserving_N := Reserving_N + 1;
            Result := (Reserve_Reopen, Expired_Match);
            return;
         end if;

         if Key_Held (Key) < Cap_Per_Key then
            if Total_Held < Cap_Total and then Empty_Slot /= 0 then
               Meta (Empty_Slot) :=
                 (State      => Reserving,
                  Key        => Key,
                  Has_Key    => True,
                  Created_At => Now,
                  Idle_Since => Now);
               Reserving_N := Reserving_N + 1;
               Result := (Reserve_Open, Empty_Slot);
               return;
            elsif Expired_Any /= 0 then
               Meta (Expired_Any).State   := Reserving;
               Meta (Expired_Any).Key     := Key;
               Meta (Expired_Any).Has_Key := True;
               Idle_N      := Idle_N - 1;
               Reserving_N := Reserving_N + 1;
               Result := (Reserve_Reopen, Expired_Any);
               return;
            end if;
         end if;

         Result := (Reserve_Wait, 0);
      end Attempt;

      procedure Try_Reserve
        (Key    : Pool_Key;
         Now    : Net.Monotonic_Instant;
         Result : out Reserve_Result)
      is
      begin
         if Run = Closed_State then
            Result := (Reserve_Closed, 0);
         elsif Waiting_N > 0 then
            --  Never jump ahead of a queued waiter (FIFO fairness).
            Result := (Reserve_Wait, 0);
         else
            Attempt (Key, Now, Result);
         end if;
      end Try_Reserve;

      procedure Grant_Head (Now : Net.Monotonic_Instant) is
         Best     : Waiter_Id := Waiter_Id'First;
         Found    : Boolean := False;
         Best_Seq : Natural := Natural'Last;
         RR       : Reserve_Result;
      begin
         for I in Waiter_Id loop
            if In_Use (I) and then not Granted (I)
              and then W_Seq (I) < Best_Seq
            then
               Best     := I;
               Best_Seq := W_Seq (I);
               Found    := True;
            end if;
         end loop;
         if not Found then
            return;
         end if;

         Attempt (W_Key (Best), Now, RR);
         if RR.Kind = Reserve_Wait then
            return;  --  head-of-line: nothing this waiter can take yet
         end if;
         Grants (Best)  := RR;
         Granted (Best) := True;
         Waiting_N      := Waiting_N - 1;
      end Grant_Head;

      procedure Begin_Wait
        (Key : Pool_Key; Id : out Waiter_Id; Ok : out Boolean)
      is
         Free : Waiter_Id := Waiter_Id'First;
      begin
         Ok := False;
         for I in Waiter_Id loop
            if not In_Use (I) then
               Free := I;
               Ok   := True;
               exit;
            end if;
         end loop;
         if not Ok then
            Id := Waiter_Id'First;
            return;
         end if;

         Id            := Free;
         In_Use (Id)   := True;
         Granted (Id)  := False;
         W_Key (Id)    := Key;
         Seq_Counter   := Seq_Counter + 1;
         W_Seq (Id)    := Seq_Counter;
         Grants (Id)   := (Reserve_Wait, 0);

         if Run = Closed_State then
            Grants (Id)  := (Reserve_Closed, 0);
            Granted (Id) := True;
         else
            Waiting_N := Waiting_N + 1;
         end if;
      end Begin_Wait;

      function Grant_Of (Id : Waiter_Id) return Reserve_Result is (Grants (Id));

      procedure End_Wait (Id : Waiter_Id) is
      begin
         In_Use (Id)  := False;
         Granted (Id) := False;
         Grants (Id)  := (Reserve_Wait, 0);
      end End_Wait;

      procedure Abandon_Wait
        (Id : Waiter_Id; Grant : out Reserve_Result; Was_Granted : out Boolean)
      is
      begin
         if Granted (Id) then
            --  A grant raced in with the timeout/cancellation: a slot is already
            --  reserved for this waiter, so hand the grant back for the caller to
            --  service (Grant_Head already decremented Waiting_N for it).
            Grant       := Grants (Id);
            Was_Granted := True;
         else
            --  Still queued: drop it from the FIFO so a returning session never
            --  grants a departed waiter and no queue slot leaks.
            Grant       := (Reserve_Wait, 0);
            Was_Granted := False;
            Waiting_N   := Waiting_N - 1;
         end if;
         In_Use (Id)  := False;
         Granted (Id) := False;
         Grants (Id)  := (Reserve_Wait, 0);
      end Abandon_Wait;

      entry Await_Grant (for Id in Waiter_Id) when Granted (Id) is
      begin
         null;
      end Await_Grant;

      procedure Confirm_Open
        (Slot         : Slot_Index;
         Now          : Net.Monotonic_Instant;
         Reusable     : Boolean;
         Became_Lease : out Boolean)
      is
      begin
         Reserving_N := Reserving_N - 1;
         if Reusable and then Run = Open_State then
            Meta (Slot).State      := Leased;
            Meta (Slot).Created_At := Now;
            Leased_N     := Leased_N + 1;
            Became_Lease := True;
         else
            Meta (Slot).State   := Empty;
            Meta (Slot).Has_Key := False;
            Became_Lease := False;
            Grant_Head (Now);
         end if;
      end Confirm_Open;

      procedure Release
        (Slot          : Slot_Index;
         Now           : Net.Monotonic_Instant;
         Reusable      : Boolean;
         Close_Session : out Boolean)
      is
      begin
         Leased_N := Leased_N - 1;
         if Reusable and then Run = Open_State then
            Meta (Slot).State      := Idle;
            Meta (Slot).Idle_Since := Now;
            Idle_N        := Idle_N + 1;
            Close_Session := False;
         else
            Meta (Slot).State   := Empty;
            Meta (Slot).Has_Key := False;
            Close_Session := True;
         end if;
         Grant_Head (Now);
      end Release;

      procedure Begin_Shutdown (To_Close : out Slot_Bool_Array) is
      begin
         To_Close := [others => False];
         Run := Closed_State;
         for I in Slot_Index loop
            if Meta (I).State = Idle then
               To_Close (I)        := True;
               Meta (I).State      := Empty;
               Meta (I).Has_Key    := False;
               Idle_N := Idle_N - 1;
            end if;
         end loop;
         for I in Waiter_Id loop
            if In_Use (I) and then not Granted (I) then
               Grants (I)  := (Reserve_Closed, 0);
               Granted (I) := True;
            end if;
         end loop;
         Waiting_N := 0;
      end Begin_Shutdown;

      entry Await_Quiescent when Leased_N = 0 and then Reserving_N = 0 is
      begin
         null;
      end Await_Quiescent;

      function Idle_Count return Natural is (Idle_N);
      function Leased_Count return Natural is (Leased_N);
      function Total_Count return Natural is (Total_Held);
      function Waiter_Count return Natural is (Waiting_N);
      function Key_Count (Key : Pool_Key) return Natural is (Key_Held (Key));
      function Is_Closed return Boolean is (Run = Closed_State);

      procedure Set_Await_Target (N : Natural) is
      begin
         Await_Target := N;
      end Set_Await_Target;

      entry Waiters_Reached when Waiting_N >= Await_Target is
      begin
         null;
      end Waiters_Reached;

   end Control;

   ---------------------------------------------------------------------------
   --  Non-protected operations
   ---------------------------------------------------------------------------

   --  Longest a blocked checkout waits on the grant barrier before returning to
   --  re-check its cancellation token and deadline. Bounds how promptly a blocked
   --  waiter observes cancellation / deadline expiry without busy-waiting, exactly
   --  like the network backend's poll slicing. A grant that lands mid-slice wakes
   --  the waiter immediately (the timed entry-call rendezvous completes at once).
   Wait_Slice : constant Duration := 0.05;

   function Now_Of
     (Pool : Session_Pool; Context : Clocks.Operation_Context)
      return Net.Monotonic_Instant is
     (if Context.Clock /= null then Context.Clock.Now
      else Pool.Clock.Now);

   procedure Configure
     (Pool        : in out Session_Pool;
      Clock       : not null Clock_Access;
      Total_Cap   : Positive := 8;
      Per_Key_Cap : Positive := 4;
      Max_Idle    : Duration := 60.0;
      Max_Age     : Duration := 600.0)
   is
   begin
      Pool.Clock := Clock;
      Pool.Ctrl.Configure (Total_Cap, Per_Key_Cap, Max_Idle, Max_Age);
   end Configure;

   function Session_Ref
     (Lease : Session_Lease) return not null access Sess.Session is
     (Lease.Pool.Slots (Lease.Slot).The_Session'Unchecked_Access);

   procedure Checkout
     (Pool    : aliased in out Session_Pool;
      Config  : Cfg.Client_Configuration;
      Context : Clocks.Operation_Context;
      Lease   : out Session_Lease;
      Status  : out Checkout_Status)
   is
      Key : constant Pool_Key := Key_Of (Config);
      RR  : Reserve_Result;
   begin
      Lease.Pool       := Pool'Unchecked_Access;
      Lease.Slot       := 0;
      Lease.Valid      := False;
      Lease.Was_Reused := False;

      if Clocks.Cancel_Requested (Context) then
         Status := Cancelled;
         return;
      elsif Clocks.Deadline_Reached (Context) then
         Status := Timed_Out;
         return;
      end if;

      Pool.Ctrl.Try_Reserve (Key, Now_Of (Pool, Context), RR);
      loop
         case RR.Kind is
            when Reserve_Closed =>
               Status := Pool_Closed;
               return;

            when Reserve_Reuse =>
               Lease.Slot       := RR.Slot;
               Lease.Was_Reused := True;
               Lease.Valid      := True;
               Status := Checked_Out;
               return;

            when Reserve_Open | Reserve_Reopen =>
               declare
                  S : constant not null access Sess.Session :=
                    Pool.Slots (RR.Slot).The_Session'Unchecked_Access;
                  Open_R : Sess.Open_Result;
                  Became : Boolean;
                  Ok     : Boolean;
               begin
                  if RR.Kind = Reserve_Reopen then
                     Sess.Close (S.all);
                  end if;
                  Sess.Open
                    (S.all,
                     Cfg.To_Session_Config (Config),
                     Cfg.To_Session_Backends (Config),
                     Context, Open_R);
                  Ok := Sess.Is_Open (Open_R)
                        and then Sess.Reusability (S.all) = Smtplib.Reusable;
                  Pool.Ctrl.Confirm_Open
                    (RR.Slot, Now_Of (Pool, Context), Ok, Became);
                  if Became then
                     Lease.Slot       := RR.Slot;
                     Lease.Was_Reused := False;
                     Lease.Valid      := True;
                     Status := Checked_Out;
                  else
                     Sess.Close (S.all);
                     Status := (if Ok then Pool_Closed else Open_Failed);
                  end if;
                  return;
               end;

            when Reserve_Wait =>
               declare
                  Id             : Waiter_Id;
                  Ok             : Boolean;
                  Granted        : Boolean := False;
                  Abandon_Grant  : Reserve_Result;
                  Raced_Grant    : Boolean;
                  Cancelled_Wait : Boolean := False;
               begin
                  Pool.Ctrl.Begin_Wait (Key, Id, Ok);
                  if not Ok then
                     Status := Capacity_Unavailable;
                     return;
                  end if;

                  --  Block on the FIFO grant barrier in bounded real-time slices,
                  --  re-checking cancellation and the deadline between slices so a
                  --  blocked checkout honours both (not only before it blocks).
                  --  The injected clock still governs idle-expiry / max-age; the
                  --  blocked-wait bound is real time, matching the network
                  --  backend's sliced timed waits.
                  loop
                     select
                        Pool.Ctrl.Await_Grant (Id);
                        Granted := True;
                        exit;
                     or
                        delay Wait_Slice;
                     end select;
                     if Clocks.Cancel_Requested (Context) then
                        Cancelled_Wait := True;
                        exit;
                     elsif Clocks.Deadline_Reached (Context) then
                        exit;
                     end if;
                  end loop;

                  if Granted then
                     RR := Pool.Ctrl.Grant_Of (Id);
                     Pool.Ctrl.End_Wait (Id);
                     --  Loop to service the granted reservation (never a Wait).
                  else
                     --  Timed out or cancelled while blocked. Leave the FIFO
                     --  consistent: honour a grant that raced in, else drop the
                     --  queued waiter cleanly.
                     Pool.Ctrl.Abandon_Wait (Id, Abandon_Grant, Raced_Grant);
                     if Raced_Grant then
                        RR := Abandon_Grant;   --  service the reserved slot
                     else
                        Status :=
                          (if Cancelled_Wait then Cancelled else Timed_Out);
                        return;
                     end if;
                  end if;
               end;
         end case;
      end loop;
   end Checkout;

   procedure Checkin
     (Pool : in out Session_Pool; Lease : in out Session_Lease) is
   begin
      if not Lease.Valid then
         return;
      end if;
      declare
         S : constant not null access Sess.Session :=
           Pool.Slots (Lease.Slot).The_Session'Unchecked_Access;
         Reusable_Now : constant Boolean :=
           Sess.Is_Open (S.all)
           and then Sess.Reusability (S.all) = Smtplib.Reusable;
         Close_It : Boolean;
      begin
         Pool.Ctrl.Release (Lease.Slot, Pool.Clock.Now, Reusable_Now, Close_It);
         if Close_It then
            Sess.Close (S.all);
         end if;
      end;
      Lease.Valid := False;
      Lease.Slot  := 0;
   end Checkin;

   procedure Shutdown (Pool : in out Session_Pool) is
      To_Close : Slot_Bool_Array;
   begin
      if Pool.Ctrl.Is_Closed then
         Pool.Ctrl.Await_Quiescent;
         return;
      end if;
      Pool.Ctrl.Begin_Shutdown (To_Close);
      for I in Slot_Index loop
         if To_Close (I) then
            Sess.Close (Pool.Slots (I).The_Session'Unchecked_Access.all);
         end if;
      end loop;
      Pool.Ctrl.Await_Quiescent;
   end Shutdown;

   function Idle_Count (Pool : Session_Pool) return Natural is
     (Pool.Ctrl.Idle_Count);
   function Leased_Count (Pool : Session_Pool) return Natural is
     (Pool.Ctrl.Leased_Count);
   function Total_Count (Pool : Session_Pool) return Natural is
     (Pool.Ctrl.Total_Count);
   function Key_Count (Pool : Session_Pool; Key : Pool_Key) return Natural is
     (Pool.Ctrl.Key_Count (Key));
   function Waiter_Count (Pool : Session_Pool) return Natural is
     (Pool.Ctrl.Waiter_Count);
   function Is_Shut_Down (Pool : Session_Pool) return Boolean is
     (Pool.Ctrl.Is_Closed);

   procedure Await_Waiters (Pool : in out Session_Pool; N : Natural) is
   begin
      Pool.Ctrl.Set_Await_Target (N);
      Pool.Ctrl.Waiters_Reached;
   end Await_Waiters;

end Smtplib.Pools;
