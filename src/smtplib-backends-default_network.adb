--  Smtplib.Backends.Default_Network -- implementation. The interface overrides
--  are thin adapters over Smtplib.Internal.Network, which owns every
--  GNAT.Sockets call; this body maps its neutral outcomes onto the interface
--  status enumerations and hides the concrete connection type.

with Smtplib.Internal.Network;

package body Smtplib.Backends.Default_Network is

   package Inet renames Smtplib.Internal.Network;
   package Net renames Smtplib.Network;
   package Clk renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Ct renames Smtplib.Network.Connectors;
   package Res renames Smtplib.Network.Resolution;

   use type Inet.Connect_Outcome;

   ---------------------------------------------------------------------------
   --  The concrete connection -- hidden here, handed out only as a neutral
   --  Connection_Reference. It owns exactly one socket handle (invariant
   --  NET-001) and never exposes it. The deadline and cancellation token are
   --  properties the connection is constructed with (captured from the connect
   --  operation context), so the stream operations carry no context of their
   --  own, matching the interface.
   ---------------------------------------------------------------------------

   type Socket_Connection is limited new Conns.Connection with record
      Handle  : Inet.Socket_Handle;
      Context : Clk.Operation_Context;
   end record;

   type Connection_Access is access all Socket_Connection;

   overriding procedure Read
     (Conn   : in out Socket_Connection;
      Into   : out Octet_Array;
      Last   : out Natural;
      Result : out Conns.Read_Status);

   overriding procedure Write_All
     (Conn   : in out Socket_Connection;
      Data   : Octet_Array;
      Result : out Conns.Write_Result);

   overriding procedure Close (Conn : in out Socket_Connection);

   ---------------------------------------------------------------------------
   --  Read
   ---------------------------------------------------------------------------

   overriding procedure Read
     (Conn   : in out Socket_Connection;
      Into   : out Octet_Array;
      Last   : out Natural;
      Result : out Conns.Read_Status)
   is
      Outcome : Inet.Io_Outcome;
   begin
      Inet.Receive
        (Handle  => Conn.Handle,
         Into    => Into,
         Context => Conn.Context,
         Last    => Last,
         Result  => Outcome);
      Result :=
        (case Outcome is
            when Inet.Io_Data      => Conns.Received,
            when Inet.Io_Ended     => Conns.End_Of_Stream,
            when Inet.Io_Timed_Out => Conns.Read_Timed_Out,
            when Inet.Io_Cancelled => Conns.Read_Cancelled,
            when Inet.Io_Failed    => Conns.Read_Failed);
   end Read;

   ---------------------------------------------------------------------------
   --  Write_All
   ---------------------------------------------------------------------------

   overriding procedure Write_All
     (Conn   : in out Socket_Connection;
      Data   : Octet_Array;
      Result : out Conns.Write_Result)
   is
      Sent    : Natural;
      Outcome : Inet.Io_Outcome;
   begin
      Inet.Send_All
        (Handle  => Conn.Handle,
         Data    => Data,
         Context => Conn.Context,
         Sent    => Sent,
         Result  => Outcome);
      Result.Bytes_Written := Sent;
      Result.Status :=
        (case Outcome is
            when Inet.Io_Data      => Conns.Fully_Written,
            when Inet.Io_Timed_Out => Conns.Write_Timed_Out,
            when Inet.Io_Cancelled => Conns.Write_Cancelled,
            when Inet.Io_Ended | Inet.Io_Failed => Conns.Write_Failed);
   end Write_All;

   ---------------------------------------------------------------------------
   --  Close (idempotent)
   ---------------------------------------------------------------------------

   overriding procedure Close (Conn : in out Socket_Connection) is
   begin
      Inet.Close (Conn.Handle);
   end Close;

   ---------------------------------------------------------------------------
   --  Resolver
   ---------------------------------------------------------------------------

   function Make_Resolver
     (Port : Smtplib.Port_Number := 25) return Dns_Resolver is
     (Dns_Resolver'(Res.Resolver with Port => Port));

   overriding procedure Resolve
     (This       : in out Dns_Resolver;
      Host       : Net.Host_Name;
      Preference : Net.Family_Preference;
      Context    : Clk.Operation_Context;
      Addresses  : out Res.Resolved_Addresses;
      Status     : out Res.Resolve_Status)
   is
      Items   : Inet.Address_Buffer;
      Count   : Inet.Result_Count;
      Outcome : Inet.Resolve_Outcome;
      List    : Res.Resolved_Addresses := Res.Empty_Addresses;
   begin
      Inet.Resolve
        (Host       => Net.Host_Image (Host),
         Port       => This.Port,
         Preference => Preference,
         Max        => Natural (Context.Limits.Max_Dns_Results),
         Context    => Context,
         Items      => Items,
         Count      => Count,
         Result     => Outcome);

      for I in 1 .. Count loop
         List := Res.Append (List, Items (I));
      end loop;
      Addresses := List;

      Status :=
        (case Outcome is
            when Inet.Resolved          => Res.Resolved,
            when Inet.Name_Not_Found    => Res.Name_Not_Found,
            when Inet.Resolve_Timed_Out => Res.Resolve_Timed_Out,
            when Inet.Resolve_Cancelled => Res.Resolve_Cancelled,
            when Inet.Resolve_Failed    => Res.Resolve_Failed);
   end Resolve;

   ---------------------------------------------------------------------------
   --  Connector
   ---------------------------------------------------------------------------

   function Make_Connector return Socket_Connector is
     (Socket_Connector'(Ct.Connector with null record));

   overriding procedure Connect
     (This          : in out Socket_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Ct.Connect_Status)
   is
      pragma Unreferenced (This, Endpoint_Info);
      Handle  : Inet.Socket_Handle;
      Outcome : Inet.Connect_Outcome;
   begin
      Conn := null;
      Inet.Connect
        (Handle  => Handle,
         Target  => Target,
         Context => Context,
         Result  => Outcome);

      if Outcome = Inet.Conn_Ok then
         declare
            Ptr : constant Connection_Access := new Socket_Connection;
         begin
            Ptr.Handle  := Handle;
            Ptr.Context := Context;
            Conn := Conns.Connection_Reference (Ptr);
         end;
         Status := Ct.Connected;
      else
         Status :=
           (case Outcome is
               when Inet.Conn_Refused   => Ct.Connect_Refused,
               when Inet.Conn_Timed_Out => Ct.Connect_Timed_Out,
               when Inet.Conn_Cancelled => Ct.Connect_Cancelled,
               when others              => Ct.Connect_Failed);
      end if;
   end Connect;

   ---------------------------------------------------------------------------
   --  Capabilities
   ---------------------------------------------------------------------------

   function Capabilities return Backend_Capabilities is
   begin
      return
        (IPv4                     => True,
         IPv6                     => True,
         Interruptible_Resolution => False,  --  getaddrinfo has no timeout hook
         Interruptible_Connect    => True,
         Interruptible_Read_Write => True,
         others                   => False);
   end Capabilities;

end Smtplib.Backends.Default_Network;
