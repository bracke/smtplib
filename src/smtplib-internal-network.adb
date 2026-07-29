--  Smtplib.Internal.Network -- raw-socket implementation over GNAT.Sockets.
--  GNAT.Sockets is private-withed by the spec, so it is visible here as well.

with Ada.Streams;
with Ada.Exceptions;

package body Smtplib.Internal.Network is

   package GS renames GNAT.Sockets;
   use type GS.Selector_Status;
   use type GS.Error_Type;
   use type GS.Family_Type;
   use type Ada.Streams.Stream_Element_Offset;
   use type Net.Monotonic_Instant;

   --  Longest a single receive/send or connect poll waits before returning to
   --  re-check the cancellation token and the deadline. Bounds how promptly a
   --  cancellation is observed without busy-waiting.
   Poll_Interval : constant := 0.1;

   ---------------------------------------------------------------------------
   --  Time slicing
   ---------------------------------------------------------------------------

   --  The time remaining until the context deadline, or -1.0 when the deadline
   --  is unbounded or unmeasurable (no clock). Never negative except the
   --  unbounded sentinel: a reached deadline yields 0.0.
   function Remaining (Context : Clocks.Operation_Context) return Duration is
   begin
      if Context.Clock /= null and then Net.Is_Bounded (Context.Timeout) then
         declare
            Now_I : constant Net.Monotonic_Instant :=
              Clocks.Now (Context.Clock.all);
            Due   : constant Net.Monotonic_Instant :=
              Net.Deadline_Instant (Context.Timeout);
         begin
            if Now_I >= Due then
               return 0.0;
            else
               return Net.Elapsed (Now_I, Due);
            end if;
         end;
      else
         return -1.0;
      end if;
   end Remaining;

   --  A selector/poll slice in [Immediate .. Poll_Interval]: the remaining time
   --  clamped to one poll interval, or a full interval when the deadline is
   --  unbounded. Immediate (0.0) is valid for a selector wait.
   function Selector_Slice
     (Context : Clocks.Operation_Context) return GS.Selector_Duration
   is
      R : constant Duration := Remaining (Context);
   begin
      if R < 0.0 then
         return Poll_Interval;
      elsif R < Poll_Interval then
         return GS.Selector_Duration (R);
      else
         return Poll_Interval;
      end if;
   end Selector_Slice;

   --  A socket receive/send timeout slice in [Min_Slice .. Poll_Interval].
   --  Unlike a selector wait, SO_RCVTIMEO/SO_SNDTIMEO treat 0.0 as "block
   --  forever", so the slice is clamped to a small positive minimum; the loop's
   --  own deadline check (not this timeout) is what ends a timed-out operation.
   Min_Slice : constant := 0.001;

   function Socket_Slice
     (Context : Clocks.Operation_Context) return GS.Timeval_Duration
   is
      R : constant Duration := Remaining (Context);
   begin
      if R < 0.0 or else R > Poll_Interval then
         return Poll_Interval;
      elsif R < Min_Slice then
         return Min_Slice;
      else
         return GS.Timeval_Duration (R);
      end if;
   end Socket_Slice;

   --  Whether a socket error resolved from an exception is a benign
   --  "try again" (a slice timeout or an interrupted syscall) rather than a
   --  real transport failure.
   function Is_Retryable (E : Ada.Exceptions.Exception_Occurrence) return Boolean
   is
      Code : constant GS.Error_Type := GS.Resolve_Exception (E);
   begin
      return Code in GS.Resource_Temporarily_Unavailable
                     | GS.Interrupted_System_Call;
   end Is_Retryable;

   ---------------------------------------------------------------------------
   --  Address conversion
   ---------------------------------------------------------------------------

   --  Convert a GNAT.Sockets Internet socket address into a backend-neutral
   --  Socket_Address stamped with Port. Only IPv4/IPv6 are handled; the caller
   --  filters other families out beforehand.
   function To_Socket_Address
     (Addr : GS.Inet_Addr_Type; Port : Smtplib.Port_Number)
      return Net.Socket_Address is
   begin
      case Addr.Family is
         when GS.Family_Inet =>
            return Net.Make_IPv4_Address
              (A    => Octet (Addr.Sin_V4 (1)),
               B    => Octet (Addr.Sin_V4 (2)),
               C    => Octet (Addr.Sin_V4 (3)),
               D    => Octet (Addr.Sin_V4 (4)),
               Port => Port);
         when GS.Family_Inet6 =>
            declare
               Bytes : Octet_Array (1 .. 16);
            begin
               for I in Bytes'Range loop
                  Bytes (I) := Octet (Addr.Sin_V6 (I));
               end loop;
               return Net.Make_IPv6_Address (Bytes => Bytes, Port => Port);
            end;
      end case;
   end To_Socket_Address;

   ---------------------------------------------------------------------------
   --  Resolve
   ---------------------------------------------------------------------------

   procedure Resolve
     (Host       : String;
      Port       : Smtplib.Port_Number;
      Preference : Net.Family_Preference;
      Max        : Natural;
      Context    : Clocks.Operation_Context;
      Items      : out Address_Buffer;
      Count      : out Result_Count;
      Result     : out Resolve_Outcome)
   is
      --  The effective cap: the smaller of the caller's Max and the ceiling.
      Cap : constant Result_Count :=
        (if Max < Max_Addresses then Max else Max_Addresses);

      Service : constant String := Smtplib.Port_Number'Image (Port);
      --  Strip the leading blank Ada'Image produces.
      Svc : constant String := Service (Service'First + 1 .. Service'Last);

      procedure Emit (Addr : Net.Socket_Address) is
      begin
         if Count < Cap then
            Count := Count + 1;
            Items (Count) := Addr;
         end if;
      end Emit;

      procedure Collect (Only : Net.Address_Family; Infos : GS.Address_Info_Array)
      is
         use type Net.Address_Family;
      begin
         for Info of Infos loop
            exit when Count >= Cap;
            if Info.Addr.Family in GS.Family_Inet_4_6 then
               declare
                  SA : constant Net.Socket_Address :=
                    To_Socket_Address (Info.Addr.Addr, Port);
               begin
                  if Net.Family (SA) = Only then
                     Emit (SA);
                  end if;
               end;
            end if;
         end loop;
      end Collect;
   begin
      Items  := [others => Net.Make_IPv4_Address (0, 0, 0, 0, Port)];
      Count  := 0;
      Result := Resolved;

      if Cap = 0 then
         return;
      end if;

      --  getaddrinfo cannot be interrupted mid-call; honour cancellation and
      --  the deadline at the boundary only.
      if Clocks.Cancel_Requested (Context) then
         Result := Resolve_Cancelled;
         return;
      end if;
      if Clocks.Deadline_Reached (Context) then
         Result := Resolve_Timed_Out;
         return;
      end if;

      declare
         Infos : constant GS.Address_Info_Array :=
           GS.Get_Address_Info
             (Host         => Host,
              Service      => Svc,
              Family       => GS.Family_Unspec,
              Mode         => GS.Socket_Stream,
              Numeric_Host => False);
      begin
         case Preference is
            when Net.No_Preference =>
               for Info of Infos loop
                  exit when Count >= Cap;
                  if Info.Addr.Family in GS.Family_Inet_4_6 then
                     Emit (To_Socket_Address (Info.Addr.Addr, Port));
                  end if;
               end loop;
            when Net.Prefer_IPv4 =>
               Collect (Net.IPv4, Infos);
               Collect (Net.IPv6, Infos);
            when Net.Prefer_IPv6 =>
               Collect (Net.IPv6, Infos);
               Collect (Net.IPv4, Infos);
         end case;
      end;
   exception
      when GS.Host_Error =>
         Count  := 0;
         Result := Name_Not_Found;
      when others =>
         Count  := 0;
         Result := Resolve_Failed;
   end Resolve;

   ---------------------------------------------------------------------------
   --  Connect
   ---------------------------------------------------------------------------

   procedure Connect
     (Handle  : out Socket_Handle;
      Target  : Net.Socket_Address;
      Context : Clocks.Operation_Context;
      Result  : out Connect_Outcome)
   is
      Family : constant GS.Family_Type :=
        (case Net.Family (Target) is
            when Net.IPv4 => GS.Family_Inet,
            when Net.IPv6 => GS.Family_Inet6);
      Server : constant GS.Sock_Addr_Type :=
        GS.Network_Socket_Address
          (GS.Inet_Addr (Net.Address_Literal (Target)),
           GS.Port_Type (Net.Port (Target)));
      Sock   : GS.Socket_Type := GS.No_Socket;
   begin
      Handle := (Socket => GS.No_Socket, Open => False);
      Result := Conn_Failed;

      begin
         GS.Create_Socket (Sock, Family, GS.Socket_Stream);
      exception
         when others =>
            Result := Conn_Failed;
            return;
      end;

      --  Initiate a non-blocking connect: Timeout 0.0 fires it and returns
      --  immediately (Status Expired), leaving the connect in progress. An
      --  immediate refusal raises here and is mapped without ever blocking.
      declare
         Init_Status : GS.Selector_Status;
      begin
         GS.Connect_Socket
           (Socket   => Sock,
            Server   => Server,
            Timeout  => 0.0,
            Selector => null,
            Status   => Init_Status);
      exception
         when E : GS.Socket_Error =>
            GS.Close_Socket (Sock);
            if GS.Resolve_Exception (E) = GS.Connection_Refused then
               Result := Conn_Refused;
            else
               Result := Conn_Failed;
            end if;
            return;
      end;

      --  Poll for writability in bounded slices, re-checking cancellation and
      --  the deadline between slices so the connect is interruptible by both.
      declare
         Sel   : GS.Selector_Type;
         R_Set : GS.Socket_Set_Type;
         W_Set : GS.Socket_Set_Type;
         St    : GS.Selector_Status;
         Done  : Boolean := False;
      begin
         GS.Create_Selector (Sel);
         while not Done loop
            if Clocks.Cancel_Requested (Context) then
               Result := Conn_Cancelled;
               Done := True;
            elsif Clocks.Deadline_Reached (Context) then
               Result := Conn_Timed_Out;
               Done := True;
            else
               GS.Empty (R_Set);
               GS.Empty (W_Set);
               GS.Set (W_Set, Sock);
               GS.Check_Selector
                 (Selector     => Sel,
                  R_Socket_Set => R_Set,
                  W_Socket_Set => W_Set,
                  Status       => St,
                  Timeout      => Selector_Slice (Context));
               case St is
                  when GS.Completed =>
                     declare
                        Opt : constant GS.Option_Type :=
                          GS.Get_Socket_Option
                            (Sock, GS.Socket_Level, GS.Error);
                     begin
                        if Opt.Error = GS.Success then
                           Result := Conn_Ok;
                        elsif Opt.Error = GS.Connection_Refused then
                           Result := Conn_Refused;
                        else
                           Result := Conn_Failed;
                        end if;
                     end;
                     Done := True;
                  when GS.Expired =>
                     null;  --  slice elapsed; loop and re-check
                  when GS.Aborted =>
                     Result := Conn_Failed;
                     Done := True;
               end case;
            end if;
         end loop;
         GS.Close_Selector (Sel);
      exception
         when others =>
            Result := Conn_Failed;
      end;

      if Result = Conn_Ok then
         Handle := (Socket => Sock, Open => True);
      else
         GS.Close_Socket (Sock);
      end if;
   exception
      when others =>
         Result := Conn_Failed;
   end Connect;

   ---------------------------------------------------------------------------
   --  Receive
   ---------------------------------------------------------------------------

   procedure Receive
     (Handle  : in out Socket_Handle;
      Into    : out Octet_Array;
      Context : Clocks.Operation_Context;
      Last    : out Natural;
      Result  : out Io_Outcome)
   is
   begin
      Into := [others => 0];
      Last := Into'First - 1;

      if not Handle.Open then
         Result := Io_Failed;
         return;
      end if;

      loop
         if Clocks.Cancel_Requested (Context) then
            Result := Io_Cancelled;
            return;
         end if;
         if Clocks.Deadline_Reached (Context) then
            Result := Io_Timed_Out;
            return;
         end if;

         GS.Set_Socket_Option
           (Handle.Socket, GS.Socket_Level,
            (Name => GS.Receive_Timeout, Timeout => Socket_Slice (Context)));

         declare
            Buffer  : Ada.Streams.Stream_Element_Array
                        (1 .. Ada.Streams.Stream_Element_Offset (Into'Length));
            SE_Last : Ada.Streams.Stream_Element_Offset;
         begin
            GS.Receive_Socket (Handle.Socket, Buffer, SE_Last);
            if SE_Last < Buffer'First then
               Result := Io_Ended;   --  peer closed cleanly
               return;
            end if;
            for I in Buffer'First .. SE_Last loop
               Into (Into'First + Natural (I - Buffer'First)) :=
                 Octet (Buffer (I));
            end loop;
            Last := Into'First + Natural (SE_Last - Buffer'First);
            Result := Io_Data;
            return;
         exception
            when E : GS.Socket_Error =>
               if not Is_Retryable (E) then
                  Result := Io_Failed;
                  return;
               end if;
               --  slice timeout / interrupted: loop and re-check the context
         end;
      end loop;
   exception
      when others =>
         Last   := Into'First - 1;
         Result := Io_Failed;
   end Receive;

   ---------------------------------------------------------------------------
   --  Send_All
   ---------------------------------------------------------------------------

   procedure Send_All
     (Handle  : in out Socket_Handle;
      Data    : Octet_Array;
      Context : Clocks.Operation_Context;
      Sent    : out Natural;
      Result  : out Io_Outcome)
   is
      Total : constant Natural := Data'Length;
   begin
      Sent := 0;

      if not Handle.Open then
         Result := Io_Failed;
         return;
      end if;

      if Total = 0 then
         Result := Io_Data;   --  nothing to send is a full write of zero octets
         return;
      end if;

      while Sent < Total loop
         if Clocks.Cancel_Requested (Context) then
            Result := Io_Cancelled;
            return;
         end if;
         if Clocks.Deadline_Reached (Context) then
            Result := Io_Timed_Out;
            return;
         end if;

         GS.Set_Socket_Option
           (Handle.Socket, GS.Socket_Level,
            (Name => GS.Send_Timeout, Timeout => Socket_Slice (Context)));

         declare
            Chunk : Ada.Streams.Stream_Element_Array
                      (1 .. Ada.Streams.Stream_Element_Offset (Total - Sent));
            SE_Last : Ada.Streams.Stream_Element_Offset;
         begin
            for I in Chunk'Range loop
               Chunk (I) :=
                 Ada.Streams.Stream_Element
                   (Data (Data'First + Sent + Natural (I - Chunk'First)));
            end loop;
            GS.Send_Socket (Handle.Socket, Chunk, SE_Last);
            if SE_Last < Chunk'First then
               Result := Io_Failed;   --  peer closed before accepting more
               return;
            end if;
            Sent := Sent + Natural (SE_Last - Chunk'First + 1);
         exception
            when E : GS.Socket_Error =>
               if not Is_Retryable (E) then
                  Result := Io_Failed;
                  return;
               end if;
               --  slice timeout / interrupted: loop and re-check the context
         end;
      end loop;

      Result := Io_Data;   --  every octet transferred
   exception
      when others =>
         Result := Io_Failed;
   end Send_All;

   ---------------------------------------------------------------------------
   --  Close (idempotent)
   ---------------------------------------------------------------------------

   procedure Close (Handle : in out Socket_Handle) is
   begin
      if Handle.Open then
         GS.Close_Socket (Handle.Socket);
      end if;
      Handle.Open := False;
      Handle.Socket := GS.No_Socket;
   exception
      when others =>
         Handle.Open := False;
         Handle.Socket := GS.No_Socket;
   end Close;

end Smtplib.Internal.Network;
