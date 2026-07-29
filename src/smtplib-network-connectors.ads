--  Smtplib.Network.Connectors -- the backend-neutral connector interface, the
--  bounded address-racing policy, the racing-driver signature, and a sequential
--  reference driver (section 14, Happy Eyeballs).
--
--  A Connector turns one socket address into a live Connection, honouring the
--  deadline and cancellation in the operation context. Address racing then tries
--  the several addresses a name resolved to. The racing policy is bounded on two
--  axes -- how many attempts may be in flight at once and how many may be made
--  in total -- and staggers the start of successive attempts. The concrete
--  parallel racer arrives with the socket backend in a later phase; this package
--  declares the policy and the driver signature, and provides a deterministic
--  sequential reference driver over the Connector interface so the machinery is
--  exercisable now.
with Smtplib.Limits;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Resolution;

package Smtplib.Network.Connectors is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Connector interface
   ---------------------------------------------------------------------------

   --  The outcome of a single connect attempt to one address.
   type Connect_Status is
     (Connected,          --  A live connection was produced.
      Connect_Refused,    --  The peer refused the connection.
      Connect_Timed_Out,  --  The operation deadline was reached.
      Connect_Cancelled,  --  Cancellation was requested.
      Connect_Failed);    --  The attempt failed for another reason.

   --  A backend that opens one connection to one resolved address.
   type Connector is limited interface;

   --  Attempt to connect to a single address. On Connected, Conn references the
   --  new connection and ownership passes to the caller; on any other status
   --  Conn is null. Endpoint_Info carries the logical target (security mode,
   --  EHLO identity, TLS name) the connection will later need.
   --  @param This The connector, which may update internal state in place.
   --  @param Target The single resolved address to connect to.
   --  @param Endpoint_Info The logical endpoint the address belongs to.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Conn The new connection on success, otherwise null.
   --  @param Status The connect outcome.
   procedure Connect
     (This          : in out Connector;
      Target        : Socket_Address;
      Endpoint_Info : Endpoint;
      Context       : Clocks.Operation_Context;
      Conn          : out Connections.Connection_Reference;
      Status        : out Connect_Status) is abstract;

   ---------------------------------------------------------------------------
   --  Address-racing policy
   ---------------------------------------------------------------------------

   --  A bounded Happy-Eyeballs policy. Max_Parallel caps in-flight attempts;
   --  Max_Total caps attempts overall; Stagger is the delay between launching
   --  successive attempts. The sequential reference driver treats Max_Parallel
   --  as one and ignores Stagger (there is nothing to overlap).
   type Attempt_Policy is record
      Max_Parallel : Smtplib.Limits.Limit_Value := 1;
      Max_Total    : Smtplib.Limits.Limit_Value := 1;
      Stagger      : Duration                    := 0.25;
   end record;

   --  Derive a policy from resource limits, taking the parallel and total
   --  attempt caps from the limits and using the default stagger.
   --  @param Limits The resource limits to read the caps from.
   --  @return A policy bounded by those caps.
   function Policy_From
     (Limits : Smtplib.Limits.Resource_Limits) return Attempt_Policy;

   ---------------------------------------------------------------------------
   --  Racing driver
   ---------------------------------------------------------------------------

   --  The signature every address-racing driver conforms to: given a connector,
   --  the resolved addresses, the endpoint, a policy, and a context, produce a
   --  connection (or a failure) and report how many attempts were made. A later
   --  phase supplies a parallel implementation; Sequential_Connect below is the
   --  reference one.
   type Race_Driver is access procedure
     (Connect_With  : in out Connector'Class;
      Targets       : Resolution.Resolved_Addresses;
      Endpoint_Info : Endpoint;
      Policy        : Attempt_Policy;
      Context       : Clocks.Operation_Context;
      Conn          : out Connections.Connection_Reference;
      Attempts      : out Smtplib.Attempt_Count;
      Status        : out Connect_Status);

   --  The sequential reference driver. It tries the addresses in resolver order,
   --  one at a time, up to Policy.Max_Total attempts, stopping at the first
   --  Connected result. It checks cancellation and the deadline before each
   --  attempt and propagates a cancelled or timed-out attempt immediately. A
   --  refused or failed attempt moves on to the next address; if none connects,
   --  the status is that of the last attempt (or Connect_Failed when there were
   --  no addresses). Conforms to Race_Driver.
   procedure Sequential_Connect
     (Connect_With  : in out Connector'Class;
      Targets       : Resolution.Resolved_Addresses;
      Endpoint_Info : Endpoint;
      Policy        : Attempt_Policy;
      Context       : Clocks.Operation_Context;
      Conn          : out Connections.Connection_Reference;
      Attempts      : out Smtplib.Attempt_Count;
      Status        : out Connect_Status);

   --  The sequential reference driver as a Race_Driver value.
   Sequential_Driver : constant Race_Driver := Sequential_Connect'Access;

end Smtplib.Network.Connectors;
