with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Internal.Buffers;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Resolution;
with Smtplib.Network.Connectors;

with Manual_Clocks;
with Scripted_Servers;

package body Network_Tests is

   use Smtplib;
   package Net renames Smtplib.Network;
   package Clk renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Res renames Smtplib.Network.Resolution;
   package Ct renames Smtplib.Network.Connectors;
   package SS renames Scripted_Servers;

   use type Conns.Read_Status;
   use type Conns.Write_Status;
   use type Conns.Connection_Reference;
   use type Net.Connection_Security;
   use type Net.Monotonic_Instant;
   use type Ct.Connect_Status;
   use type SS.Script;

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   function To_Str (Bytes : Octet_Array) return String is
      Buf : String (1 .. Bytes'Length);
   begin
      for I in 0 .. Bytes'Length - 1 loop
         Buf (Buf'First + I) := Character'Val (Natural (Bytes (Bytes'First + I)));
      end loop;
      return Buf;
   end To_Str;

   ---------------------------------------------------------------------------
   --  NET-WRITE-001: Write_All writes the full slice.
   ---------------------------------------------------------------------------

   procedure Test_Write_Full (T : in out Fixture) is
      pragma Unreferenced (T);
      C     : aliased SS.Scripted_Connection;
      WR    : Conns.Write_Result;
   begin
      SS.Open (C, SS.Empty_Script);
      C.Write_All (Bytes ("EHLO host" & SS.CRLF), WR);
      Assert (WR.Status = Conns.Fully_Written, "full write status");
      Assert (WR.Bytes_Written = 11, "full write count");
   end Test_Write_Full;

   ---------------------------------------------------------------------------
   --  NET-WRITE-002: a budget-limited connection reports a short write with the
   --  exact octets transferred.
   ---------------------------------------------------------------------------

   procedure Test_Write_Partial (T : in out Fixture) is
      pragma Unreferenced (T);
      C     : aliased SS.Scripted_Connection;
      WR    : Conns.Write_Result;
   begin
      SS.Open (C, SS.Empty_Script, Accept_Budget => 4);
      C.Write_All (Bytes ("HELO world"), WR);
      Assert (WR.Status = Conns.Write_Failed, "short write is non-success");
      Assert (WR.Bytes_Written = 4, "short write reports exact count");
   end Test_Write_Partial;

   ---------------------------------------------------------------------------
   --  NET-CLOSE-001: Close is idempotent.
   ---------------------------------------------------------------------------

   procedure Test_Close_Idempotent (T : in out Fixture) is
      pragma Unreferenced (T);
      C     : aliased SS.Scripted_Connection;
      Buf   : Octet_Array (1 .. 16);
      Last  : Natural;
      RS    : Conns.Read_Status;
   begin
      SS.Open (C, SS.Empty_Script);
      C.Close;
      C.Close;  --  second call is a safe no-op
      Assert (SS.Is_Closed (C), "closed after Close");
      C.Read (Buf, Last, RS);
      Assert (RS = Conns.End_Of_Stream, "read on closed connection ends stream");
   end Test_Close_Idempotent;

   ---------------------------------------------------------------------------
   --  NET-READ-001: staged bytes are returned fragmented across reads and
   --  reassemble to the original.
   ---------------------------------------------------------------------------

   procedure Test_Read_Fragmented (T : in out Fixture) is
      pragma Unreferenced (T);
      C     : aliased SS.Scripted_Connection;
      Script : constant SS.Script :=
        SS.Empty_Script & SS.Speak (SS.Line (220, "greeting here"));
      Buf   : Octet_Array (1 .. 4);
      Last  : Natural;
      RS    : Conns.Read_Status;
      Acc   : String (1 .. 64);
      Len   : Natural := 0;
      Reads : Natural := 0;
   begin
      --  Read at most three octets per call to force fragmentation.
      SS.Open (C, Script, Read_Fragment => 3);
      loop
         C.Read (Buf, Last, RS);
         exit when RS /= Conns.Received;
         Reads := Reads + 1;
         for I in Buf'First .. Last loop
            Len := Len + 1;
            Acc (Len) := Character'Val (Natural (Buf (I)));
         end loop;
         Assert (Last - Buf'First + 1 <= 3, "fragment never exceeds cap");
      end loop;
      Assert (Reads > 1, "reply arrived in multiple fragments");
      Assert (Acc (1 .. Len) = SS.Line (220, "greeting here"),
              "fragments reassemble to the staged reply");
   end Test_Read_Fragmented;

   ---------------------------------------------------------------------------
   --  NET-DEADLINE-001 (NET-002): a deadline from the clock expires only once
   --  the clock is advanced past it; before that, staged data still reads.
   ---------------------------------------------------------------------------

   procedure Test_Deadline (T : in out Fixture) is
      pragma Unreferenced (T);
      C     : aliased SS.Scripted_Connection;
      Dead  : constant Net.Deadline := Net.Deadline_At (Net.Epoch + 5.0);
      Buf   : Octet_Array (1 .. 32);
      Last  : Natural;
      RS    : Conns.Read_Status;
   begin
      SS.Open
        (C,
         SS.Empty_Script & SS.Speak (SS.Line (220, "hi")),
         Deadline => Dead);

      --  The greeting is available immediately.
      C.Read (Buf, Last, RS);
      Assert (RS = Conns.Received, "data before deadline");

      --  With nothing more staged and the time not yet at the deadline, the
      --  double still cannot block: it reports a timeout rather than 0 bytes.
      SS.Advance (C, 10.0);
      C.Read (Buf, Last, RS);
      Assert (RS = Conns.Read_Timed_Out, "deadline expiry after time advance");
   end Test_Deadline;

   ---------------------------------------------------------------------------
   --  NET-CANCEL-001: a tripped token cancels reads and writes.
   ---------------------------------------------------------------------------

   procedure Test_Cancellation (T : in out Fixture) is
      pragma Unreferenced (T);
      C     : aliased SS.Scripted_Connection;
      Buf   : Octet_Array (1 .. 16);
      Last  : Natural;
      RS    : Conns.Read_Status;
      WR    : Conns.Write_Result;
   begin
      SS.Open (C, SS.Empty_Script);
      SS.Cancel (C);
      C.Read (Buf, Last, RS);
      Assert (RS = Conns.Read_Cancelled, "read cancelled");
      C.Write_All (Bytes ("NOOP" & SS.CRLF), WR);
      Assert (WR.Status = Conns.Write_Cancelled, "write cancelled");
   end Test_Cancellation;

   ---------------------------------------------------------------------------
   --  NET-ENDPOINT-001: the security mode is exactly the one supplied, never
   --  inferred from the port; the TLS server name defaults to the host.
   ---------------------------------------------------------------------------

   procedure Test_Endpoint_Mode (T : in out Fixture) is
      pragma Unreferenced (T);
      Plain : constant Net.Endpoint :=
        Net.Make_Endpoint ("mx.example.com", 25, Net.Plaintext, "client.example");
      Impl  : constant Net.Endpoint :=
        Net.Make_Endpoint ("mx.example.com", 25, Net.Implicit_Tls,
                           "client.example");
      Start : constant Net.Endpoint :=
        Net.Make_Endpoint ("mx.example.com", 587, Net.Starttls, "client.example");
   begin
      Assert (Net.Endpoint_Security (Plain) = Net.Plaintext,
              "port 25 stays plaintext when declared plaintext");
      Assert (Net.Endpoint_Security (Impl) = Net.Implicit_Tls,
              "port 25 is implicit TLS when declared so (not inferred)");
      Assert (Net.Endpoint_Security (Start) = Net.Starttls, "starttls preserved");
      Assert (Net.Endpoint_Tls_Server_Name (Plain) = "mx.example.com",
              "tls server name defaults to host");
      Assert (Net.Host_Image (Net.Endpoint_Host (Plain)) = "mx.example.com",
              "host preserved");
   end Test_Endpoint_Mode;

   ---------------------------------------------------------------------------
   --  NET-BUFFER-001: the bounded FIFO appends, takes, wraps, and never grows.
   ---------------------------------------------------------------------------

   procedure Test_Buffer (T : in out Fixture) is
      pragma Unreferenced (T);
      package Fifo is new Smtplib.Internal.Buffers.Octet_Fifo (Capacity => 8);
      B        : Fifo.Buffer := Fifo.Empty;
      Accepted : Natural;
      Into     : Octet_Array (1 .. 5);
      Last     : Natural;
   begin
      Fifo.Append (B, Bytes ("ABCDEFGHIJ"), Accepted);
      Assert (Accepted = 8, "append accepts only what fits (bounded)");
      Assert (Fifo.Is_Full (B), "buffer full at capacity");

      Fifo.Take (B, Into, Last);
      Assert (Last - Into'First + 1 = 5, "take five");
      Assert (To_Str (Into (Into'First .. Last)) = "ABCDE", "FIFO order out");

      --  Room re-opens; appending wraps around the ring without growth.
      Fifo.Append (B, Bytes ("xyz"), Accepted);
      Assert (Accepted = 3, "append after take wraps");
      Assert (Fifo.Length (B) = 6, "length tracks contents");
      Assert (Fifo.Peek (B, 1) = Octet (Character'Pos ('F')), "peek head");
   end Test_Buffer;

   ---------------------------------------------------------------------------
   --  Sequential address-racing driver.
   ---------------------------------------------------------------------------

   type Fake_Connector is new Ct.Connector with record
      Calls      : Natural := 0;
      Succeed_On : Natural := 0;
   end record;

   overriding procedure Connect
     (This          : in out Fake_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Ct.Connect_Status);

   overriding procedure Connect
     (This          : in out Fake_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Ct.Connect_Status)
   is
      pragma Unreferenced (Target, Endpoint_Info, Context);
   begin
      This.Calls := This.Calls + 1;
      Conn := null;
      if This.Succeed_On /= 0 and then This.Calls = This.Succeed_On then
         Status := Ct.Connected;
      else
         Status := Ct.Connect_Refused;
      end if;
   end Connect;

   function Two_Targets return Res.Resolved_Addresses is
      List : Res.Resolved_Addresses := Res.Empty_Addresses;
   begin
      List := Res.Append (List, Net.Make_IPv4_Address (192, 0, 2, 1, 25));
      List := Res.Append (List, Net.Make_IPv4_Address (192, 0, 2, 2, 25));
      return List;
   end Two_Targets;

   End_Pt : constant Net.Endpoint :=
     Net.Make_Endpoint ("mx.example.com", 25, Net.Plaintext, "client");

   Policy : constant Ct.Attempt_Policy :=
     (Max_Parallel => 1, Max_Total => 5, Stagger => 0.0);

   --  NET-RACE-001: the driver tries addresses in order and stops at the first
   --  connect, reporting the attempt count.
   procedure Test_Race_Second (T : in out Fixture) is
      pragma Unreferenced (T);
      Connector : Fake_Connector := (Ct.Connector with Calls => 0, Succeed_On => 2);
      Ctx       : Clk.Operation_Context;
      Conn      : Conns.Connection_Reference;
      Attempts  : Attempt_Count;
      Status    : Ct.Connect_Status;
   begin
      Ct.Sequential_Connect
        (Connector, Two_Targets, End_Pt, Policy, Ctx, Conn, Attempts, Status);
      Assert (Status = Ct.Connected, "connects on the second address");
      Assert (Attempts = 2, "exactly two attempts");
   end Test_Race_Second;

   --  NET-RACE-002: all attempts refused -> the last failure and every address
   --  tried.
   procedure Test_Race_All_Fail (T : in out Fixture) is
      pragma Unreferenced (T);
      Connector : Fake_Connector := (Ct.Connector with Calls => 0, Succeed_On => 0);
      Ctx       : Clk.Operation_Context;
      Conn      : Conns.Connection_Reference;
      Attempts  : Attempt_Count;
      Status    : Ct.Connect_Status;
   begin
      Ct.Sequential_Connect
        (Connector, Two_Targets, End_Pt, Policy, Ctx, Conn, Attempts, Status);
      Assert (Status = Ct.Connect_Refused, "reports the last failure");
      Assert (Attempts = 2, "both addresses tried");
      Assert (Conn = null, "no connection on failure");
   end Test_Race_All_Fail;

   --  NET-RACE-003: a tripped token cancels before the first attempt.
   procedure Test_Race_Cancelled (T : in out Fixture) is
      pragma Unreferenced (T);
      Token     : aliased Manual_Clocks.Manual_Token := Manual_Clocks.Create_Token;
      Connector : Fake_Connector := (Ct.Connector with Calls => 0, Succeed_On => 1);
      Conn      : Conns.Connection_Reference;
      Attempts  : Attempt_Count;
      Status    : Ct.Connect_Status;
   begin
      Manual_Clocks.Request_Cancel (Token);
      declare
         Ctx : constant Clk.Operation_Context :=
           Clk.Make_Context (Cancel => Token'Access);
      begin
         Ct.Sequential_Connect
           (Connector, Two_Targets, End_Pt, Policy, Ctx, Conn, Attempts, Status);
      end;
      Assert (Status = Ct.Connect_Cancelled, "cancelled before connecting");
      Assert (Attempts = 0, "no attempt made after cancellation");
   end Test_Race_Cancelled;

   ---------------------------------------------------------------------------
   --  NET-CLOCK-001: the monotonic clock double and the context helpers -- a
   --  deadline is reached only after the clock advances, and cancellation is
   --  observed through the context.
   ---------------------------------------------------------------------------

   procedure Test_Clock_Context (T : in out Fixture) is
      pragma Unreferenced (T);
      Clock : aliased Manual_Clocks.Manual_Clock := Manual_Clocks.Create;
      Token : aliased Manual_Clocks.Manual_Token := Manual_Clocks.Create_Token;
      Ctx   : constant Clk.Operation_Context :=
        Clk.Make_Context
          (Clock   => Clock'Access,
           Cancel  => Token'Access,
           Timeout => Clk.Deadline_After (Clock, 5.0));
   begin
      Assert (not Clk.Deadline_Reached (Ctx), "deadline not reached yet");
      Assert (not Clk.Cancel_Requested (Ctx), "not cancelled initially");
      Manual_Clocks.Advance (Clock, 6.0);
      Assert (Clk.Deadline_Reached (Ctx), "deadline reached after advance");
      Manual_Clocks.Request_Cancel (Token);
      Assert (Clk.Cancel_Requested (Ctx), "cancellation observed via context");
   end Test_Clock_Context;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("NET-WRITE-001: full-slice write", Test_Write_Full'Access));
      Suite.Add_Test
        (Caller.Create ("NET-WRITE-002: short-write reporting",
         Test_Write_Partial'Access));
      Suite.Add_Test
        (Caller.Create ("NET-CLOSE-001: idempotent close",
         Test_Close_Idempotent'Access));
      Suite.Add_Test
        (Caller.Create ("NET-READ-001: fragmented reads",
         Test_Read_Fragmented'Access));
      Suite.Add_Test
        (Caller.Create ("NET-DEADLINE-001: monotonic deadline expiry",
         Test_Deadline'Access));
      Suite.Add_Test
        (Caller.Create ("NET-CANCEL-001: cancellation", Test_Cancellation'Access));
      Suite.Add_Test
        (Caller.Create ("NET-ENDPOINT-001: security mode not inferred from port",
         Test_Endpoint_Mode'Access));
      Suite.Add_Test
        (Caller.Create ("NET-BUFFER-001: bounded FIFO", Test_Buffer'Access));
      Suite.Add_Test
        (Caller.Create ("NET-RACE-001: race connects on second address",
         Test_Race_Second'Access));
      Suite.Add_Test
        (Caller.Create ("NET-RACE-002: race exhausts all addresses",
         Test_Race_All_Fail'Access));
      Suite.Add_Test
        (Caller.Create ("NET-RACE-003: race cancelled before first attempt",
         Test_Race_Cancelled'Access));
      Suite.Add_Test
        (Caller.Create ("NET-CLOCK-001: clock double and context helpers",
         Test_Clock_Context'Access));
   end Add_Tests;

end Network_Tests;
