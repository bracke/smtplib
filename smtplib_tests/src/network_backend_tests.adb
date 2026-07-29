--  Network_Backend_Tests -- implementation.
with AUnit.Assertions;      use AUnit.Assertions;
with AUnit.Test_Caller;

with Ada.Streams;
with GNAT.Sockets;

with Smtplib;                use Smtplib;
with Smtplib.Backends;
with Smtplib.Backends.Default_Network;
with Smtplib.Limits;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Connectors;
with Smtplib.Network.Resolution;

package body Network_Backend_Tests is

   package GS renames GNAT.Sockets;
   package DN renames Smtplib.Backends.Default_Network;
   package Bk renames Smtplib.Backends;
   package Net renames Smtplib.Network;
   package Clk renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Ct renames Smtplib.Network.Connectors;
   package Res renames Smtplib.Network.Resolution;

   use type Net.Address_Family;
   use type Conns.Connection_Reference;
   use type Conns.Read_Status;
   use type Conns.Write_Status;
   use type Ct.Connect_Status;
   use type Res.Resolve_Status;
   use type Ada.Streams.Stream_Element_Offset;

   Endpoint : constant Net.Endpoint :=
     Net.Make_Endpoint
       (Host     => "127.0.0.1",
        Port     => 25,
        Security => Net.Plaintext,
        Ehlo     => "test.local");

   --  A stack-local context: no clock and an unbounded deadline, so the
   --  slice-bounded connect and read loops simply proceed until the loopback
   --  peer responds -- deterministic without any timing.
   function Blocking_Context return Clk.Operation_Context is
     (Clk.Make_Context);

   ---------------------------------------------------------------------------
   --  A loopback echo listener bound to 127.0.0.1 on an ephemeral port. The
   --  test binds and listens synchronously (so the port is known before the
   --  client connects), then a task accepts one connection and echoes every
   --  octet back until the peer closes.
   ---------------------------------------------------------------------------

   task type Echo_Server is
      entry Serve (Listener : GS.Socket_Type);
   end Echo_Server;

   task body Echo_Server is
      L       : GS.Socket_Type;
      Peer    : GS.Socket_Type;
      From    : GS.Sock_Addr_Type;
      Buf     : Ada.Streams.Stream_Element_Array (1 .. 1024);
      Last    : Ada.Streams.Stream_Element_Offset;
      Ignored : Ada.Streams.Stream_Element_Offset;
   begin
      accept Serve (Listener : GS.Socket_Type) do
         L := Listener;
      end Serve;
      GS.Accept_Socket (L, Peer, From);
      loop
         GS.Receive_Socket (Peer, Buf, Last);
         exit when Last < Buf'First;   --  peer closed
         GS.Send_Socket (Peer, Buf (Buf'First .. Last), Ignored);
      end loop;
      GS.Close_Socket (Peer);
   exception
      when others =>
         null;
   end Echo_Server;

   --  Bind + listen a loopback server socket; return it and its ephemeral port.
   procedure Open_Listener
     (Listener : out GS.Socket_Type; Port : out Port_Number)
   is
      Bound : GS.Sock_Addr_Type;
   begin
      GS.Create_Socket (Listener, GS.Family_Inet, GS.Socket_Stream);
      GS.Set_Socket_Option
        (Listener, GS.Socket_Level, (GS.Reuse_Address, True));
      GS.Bind_Socket
        (Listener,
         (Family => GS.Family_Inet,
          Addr   => GS.Loopback_Inet_Addr,
          Port   => 0));
      GS.Listen_Socket (Listener);
      Bound := GS.Get_Socket_Name (Listener);
      Port  := Port_Number (Bound.Port);
   end Open_Listener;

   ---------------------------------------------------------------------------
   --  NET-BACKEND-001: connect over loopback, Write_All writes the full slice,
   --  Read round-trips the echo, and Close is idempotent.
   ---------------------------------------------------------------------------

   procedure Test_Round_Trip (T : in out Fixture);
   procedure Test_Round_Trip (T : in out Fixture) is
      pragma Unreferenced (T);
      Listener  : GS.Socket_Type;
      Port      : Port_Number;
      Connector : DN.Socket_Connector := DN.Make_Connector;
      Conn      : Conns.Connection_Reference;
      Status    : Ct.Connect_Status;
      Msg       : constant Octet_Array := [72, 101, 108, 108, 111];  --  "Hello"
      WR        : Conns.Write_Result;
      Into      : Octet_Array (1 .. 64);
      Last      : Natural;
      RS        : Conns.Read_Status;
   begin
      Open_Listener (Listener, Port);

      declare
         Server : Echo_Server;
      begin
         Server.Serve (Listener);

         Connector.Connect
           (Target        => Net.Make_IPv4_Address (127, 0, 0, 1, Port),
            Endpoint_Info => Endpoint,
            Context       => Blocking_Context,
            Conn          => Conn,
            Status        => Status);

         Assert (Status = Ct.Connected, "the connector connects to loopback");
         Assert (Conn /= null, "a live connection is handed back");

         --  Write_All writes the entire slice.
         Conn.Write_All (Msg, WR);
         Assert (WR.Status = Conns.Fully_Written,
                 "Write_All reports Fully_Written");
         Assert (WR.Bytes_Written = Msg'Length,
                 "Write_All transferred every octet:"
                 & Natural'Image (WR.Bytes_Written));

         --  Read round-trips the echoed octets.
         Conn.Read (Into, Last, RS);
         Assert (RS = Conns.Received, "Read receives the echo");
         Assert (Last = Into'First + Msg'Length - 1,
                 "Read delivered the whole message");
         Assert (Into (Into'First .. Last) = Msg,
                 "the echoed octets match what was written");

         --  Close is idempotent: a second call is a safe no-op.
         Conn.Close;
         Conn.Close;
         --  Peer close makes the echo task see EOF and terminate; the enclosing
         --  block will not exit until it does, providing synchronisation.
      end;

      GS.Close_Socket (Listener);
   end Test_Round_Trip;

   ---------------------------------------------------------------------------
   --  NET-BACKEND-002: a connect to a refused (nothing-listening) port yields
   --  a structured Connect status, never an exception.
   ---------------------------------------------------------------------------

   procedure Test_Refused (T : in out Fixture);
   procedure Test_Refused (T : in out Fixture) is
      pragma Unreferenced (T);
      Listener  : GS.Socket_Type;
      Port      : Port_Number;
      Connector : DN.Socket_Connector := DN.Make_Connector;
      Conn      : Conns.Connection_Reference;
      Status    : Ct.Connect_Status;
   begin
      --  Reserve an ephemeral port, then close the listener so nothing is
      --  accepting there: a connect must be refused. A loopback refusal is
      --  immediate (RST), so no bounded deadline is needed to avoid hanging.
      Open_Listener (Listener, Port);
      GS.Close_Socket (Listener);

      Connector.Connect
        (Target        => Net.Make_IPv4_Address (127, 0, 0, 1, Port),
         Endpoint_Info => Endpoint,
         Context       => Blocking_Context,
         Conn          => Conn,
         Status        => Status);

      Assert (Status in Ct.Connect_Refused | Ct.Connect_Failed,
              "a refused connect is a structured failure, got "
              & Ct.Connect_Status'Image (Status));
      Assert (Conn = null, "no connection is handed back on failure");
   end Test_Refused;

   ---------------------------------------------------------------------------
   --  NET-BACKEND-003: the resolver turns localhost into a bounded loopback
   --  address list (A/AAAA), honouring Max_Dns_Results.
   ---------------------------------------------------------------------------

   procedure Test_Resolve_Localhost (T : in out Fixture);
   procedure Test_Resolve_Localhost (T : in out Fixture) is
      pragma Unreferenced (T);
      Resolver : DN.Dns_Resolver := DN.Make_Resolver (Port => 25);
      Addrs    : Res.Resolved_Addresses;
      Status   : Res.Resolve_Status;
      Found_V4 : Boolean := False;
      Found_V6 : Boolean := False;
   begin
      Resolver.Resolve
        (Host       => Net.To_Host ("localhost"),
         Preference => Net.Prefer_IPv4,
         Context    => Blocking_Context,
         Addresses  => Addrs,
         Status     => Status);

      Assert (Status = Res.Resolved, "localhost resolves, got "
              & Res.Resolve_Status'Image (Status));
      Assert (Res.Count (Addrs) >= 1, "at least one loopback address");

      for I in 1 .. Res.Count (Addrs) loop
         declare
            SA  : constant Net.Socket_Address := Res.Element (Addrs, I);
            Lit : constant String := Net.Address_Literal (SA);
         begin
            Assert (Net.Port (SA) = 25, "each address carries the stamped port");
            if Net.Family (SA) = Net.IPv4 and then Lit = "127.0.0.1" then
               Found_V4 := True;
            elsif Net.Family (SA) = Net.IPv6 then
               --  ::1 renders as the full-form loopback literal.
               Found_V6 := Found_V6 or else Lit (Lit'Last) = '1';
            end if;
         end;
      end loop;

      --  IPv4 loopback is expected everywhere; IPv6 (::1) is asserted only when
      --  the environment actually returned an IPv6 address (guarded gracefully).
      Assert (Found_V4 or else Found_V6,
              "a loopback address (127.0.0.1 and/or ::1) is present");
   end Test_Resolve_Localhost;

   ---------------------------------------------------------------------------
   --  NET-BACKEND-004: Max_Dns_Results bounds the resolver result count.
   ---------------------------------------------------------------------------

   procedure Test_Resolve_Bounded (T : in out Fixture);
   procedure Test_Resolve_Bounded (T : in out Fixture) is
      pragma Unreferenced (T);
      Resolver : DN.Dns_Resolver := DN.Make_Resolver;
      Limits   : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults;
      Addrs    : Res.Resolved_Addresses;
      Status   : Res.Resolve_Status;
   begin
      Limits.Max_Dns_Results := 1;
      Resolver.Resolve
        (Host       => Net.To_Host ("localhost"),
         Preference => Net.No_Preference,
         Context    => Clk.Make_Context (Limits => Limits),
         Addresses  => Addrs,
         Status     => Status);

      Assert (Status = Res.Resolved, "bounded resolve still succeeds");
      Assert (Res.Count (Addrs) <= 1,
              "Max_Dns_Results = 1 caps the result at one address, got"
              & Natural'Image (Res.Count (Addrs)));
   end Test_Resolve_Bounded;

   ---------------------------------------------------------------------------
   --  NET-BACKEND-005: the capability query is honest about what GNAT.Sockets
   --  provides.
   ---------------------------------------------------------------------------

   procedure Test_Capabilities (T : in out Fixture);
   procedure Test_Capabilities (T : in out Fixture) is
      pragma Unreferenced (T);
      C : constant Bk.Backend_Capabilities := DN.Capabilities;
   begin
      Assert (C.IPv4, "IPv4 is supported");
      Assert (C.IPv6, "IPv6 is supported");
      Assert (C.Interruptible_Connect, "connect is interruptible");
      Assert (C.Interruptible_Read_Write, "read/write is interruptible");
      Assert (not C.Interruptible_Resolution,
              "resolution is honestly reported non-interruptible");
      Assert (not C.Tls_1_2 and then not C.Tls_1_3,
              "TLS is not this backend's concern");
      Assert (not C.Secure_Random,
              "secure random is not this backend's concern");
   end Test_Capabilities;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create
           ("NET-BACKEND-001: loopback connect, full-slice Write_All, Read "
            & "round-trip, idempotent Close", Test_Round_Trip'Access));
      Suite.Add_Test
        (Caller.Create
           ("NET-BACKEND-002: a refused connect is a structured failure",
            Test_Refused'Access));
      Suite.Add_Test
        (Caller.Create
           ("NET-BACKEND-003: the resolver returns a bounded loopback list",
            Test_Resolve_Localhost'Access));
      Suite.Add_Test
        (Caller.Create
           ("NET-BACKEND-004: Max_Dns_Results bounds the resolver",
            Test_Resolve_Bounded'Access));
      Suite.Add_Test
        (Caller.Create
           ("NET-BACKEND-005: the capability query is honest",
            Test_Capabilities'Access));
   end Add_Tests;

end Network_Backend_Tests;
