--  Smtplib.Backends.Default_Network -- the default network backend over
--  GNAT.Sockets (sections 14, 43).
--
--  This backend supplies concrete implementations of the three backend-neutral
--  transport interfaces -- a resolver, a connector, and (behind them) a live
--  connection -- over the operating system's TCP/IP stack via GNAT.Sockets. All
--  raw-socket code lives in this unit and in its private helper
--  Smtplib.Internal.Network; the dependency-boundary audit in tools/check_smtplib
--  permits GNAT.Sockets nowhere else in the core, exactly as host file I/O is
--  confined to the file-source and spool units. No native socket handle, file
--  descriptor, or GNAT.Sockets type appears in this spec: the concrete
--  connection type is hidden in the body and handed out only through the neutral
--  Connection_Reference.
--
--  The three interface contracts are honoured by construction. The resolver does
--  forward resolution only (A and AAAA, never reverse DNS), bounded by the
--  smaller of its list ceiling and the context's Max_Dns_Results. The connector
--  uses a non-blocking connect with a slice-bounded writability poll, so connect
--  is interruptible by the operation deadline and cancellation token. A
--  connection's Read reports a definite status and never returns zero octets as
--  success; Write_All either writes the whole slice or reports the exact octet
--  count transferred; Close is idempotent (invariant NET-001).
--
--  The capability query is honest (section 43): it reports IPv4, IPv6, and
--  interruptible connect/read/write as supported, interruptible resolution as
--  unsupported (getaddrinfo is a single blocking call with no timeout hook), and
--  every TLS/random property as not this backend's concern.
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Connectors;
with Smtplib.Network.Resolution;

package Smtplib.Backends.Default_Network is

   --  Not Preelaborate: this backend depends on GNAT.Sockets (through
   --  Smtplib.Internal.Network), which is not preelaborable. The impurity is
   --  confined to this backend and its private helper.

   ---------------------------------------------------------------------------
   --  Resolver
   ---------------------------------------------------------------------------

   --  A DNS resolver over getaddrinfo. Limited (a backend has identity and is
   --  never copied) and stateless apart from the port it stamps on results.
   type Dns_Resolver is
     limited new Smtplib.Network.Resolution.Resolver with private;

   --  A resolver that stamps every resolved address with Port. Because the
   --  Resolver interface carries no port, the port a name resolves "for" is
   --  fixed here so the produced addresses are directly connectable.
   --  @param Port The port to stamp on every resolved address.
   --  @return The resolver.
   function Make_Resolver
     (Port : Smtplib.Port_Number := 25) return Dns_Resolver;

   --  Resolve Host into a bounded, family-ordered address list (A and AAAA;
   --  never reverse DNS), bounded by the smaller of the list ceiling and
   --  Context's Max_Dns_Results. Honours cancellation and the deadline at the
   --  call boundary.
   overriding procedure Resolve
     (This       : in out Dns_Resolver;
      Host       : Smtplib.Network.Host_Name;
      Preference : Smtplib.Network.Family_Preference;
      Context    : Smtplib.Network.Clocks.Operation_Context;
      Addresses  : out Smtplib.Network.Resolution.Resolved_Addresses;
      Status     : out Smtplib.Network.Resolution.Resolve_Status);

   ---------------------------------------------------------------------------
   --  Connector
   ---------------------------------------------------------------------------

   --  A TCP connector over GNAT.Sockets. Limited and stateless.
   type Socket_Connector is
     limited new Smtplib.Network.Connectors.Connector with private;

   --  A fresh connector.
   --  @return The connector.
   function Make_Connector return Socket_Connector;

   --  Connect to a single resolved address, honouring the deadline and
   --  cancellation in Context (non-blocking connect + slice-bounded poll). On
   --  Connected, Conn references a live connection and ownership passes to the
   --  caller; on any other status Conn is null.
   overriding procedure Connect
     (This          : in out Socket_Connector;
      Target        : Smtplib.Network.Socket_Address;
      Endpoint_Info : Smtplib.Network.Endpoint;
      Context       : Smtplib.Network.Clocks.Operation_Context;
      Conn          : out Smtplib.Network.Connections.Connection_Reference;
      Status        : out Smtplib.Network.Connectors.Connect_Status);

   ---------------------------------------------------------------------------
   --  Capability query
   ---------------------------------------------------------------------------

   --  This backend's HONEST capability declaration: IPv4, IPv6, and
   --  interruptible connect and read/write are supported; interruptible
   --  resolution is NOT (getaddrinfo has no timeout hook); every TLS and random
   --  property is not this backend's concern and is reported unsupported.
   --  @return The network backend's capability declaration.
   function Capabilities return Backend_Capabilities;

private

   type Dns_Resolver is
     limited new Smtplib.Network.Resolution.Resolver with record
      Port : Smtplib.Port_Number := 25;
   end record;

   type Socket_Connector is
     limited new Smtplib.Network.Connectors.Connector with null record;

end Smtplib.Backends.Default_Network;
