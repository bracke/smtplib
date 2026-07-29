--  Smtplib.Network -- backend-neutral network value types (section 14).
--
--  This is the root of the library's transport-facing layer, and it is
--  deliberately free of any concrete backend: there is no socket, file
--  descriptor, TLS library, or operating-system type anywhere in it. It
--  supplies only immutable value types -- address families, connection security
--  modes, monotonic time and deadlines, socket addresses, and destination
--  endpoints -- on which the backend-neutral interfaces (Connection, Resolver,
--  Connector) in the child packages are built. The concrete GNAT.Sockets and TLS
--  backends arrive in a later phase and depend on this layer, never the reverse.
--
--  Two rules of the network layer are embodied here as types rather than prose.
--  A destination's connection security mode is an explicit constructor argument
--  with no default, so it is never inferred from a port number (a plaintext port
--  25 endpoint and an implicit-TLS port 25 endpoint are both expressible and
--  distinct). And a deadline is built only from a Monotonic_Instant read from a
--  Monotonic_Clock; there is no constructor from wall-clock time, so a network
--  deadline can never be a wall-clock value (invariant NET-002).
with Smtplib.Text;

package Smtplib.Network is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Address families and connection security
   ---------------------------------------------------------------------------

   --  The IP address family of a resolved endpoint.
   type Address_Family is (IPv4, IPv6);

   --  A caller's preference when both families are available for a name. No
   --  preference lets the resolver order results by its own policy.
   type Family_Preference is (No_Preference, Prefer_IPv4, Prefer_IPv6);

   --  How transport security is established on a connection. This is always an
   --  explicit property of an endpoint and is never inferred from the port.
   type Connection_Security is
     (Plaintext,      --  No TLS. Cleartext SMTP.
      Starttls,       --  Begin in cleartext, upgrade in-band with STARTTLS.
      Implicit_Tls);  --  TLS from the first byte (SMTPS).

   ---------------------------------------------------------------------------
   --  Monotonic time and deadlines (section 36)
   ---------------------------------------------------------------------------

   --  A point on a monotonic timeline. It has no relation to wall-clock time
   --  and no calendar meaning; only differences and ordering are defined.
   --  Instances are produced by a Monotonic_Clock (see child package Clocks).
   type Monotonic_Instant is private;

   --  An arbitrary fixed origin of the monotonic timeline, useful for building
   --  test clocks and for expressing "the beginning" without a wall-clock read.
   Epoch : constant Monotonic_Instant;

   --  Advance an instant by a non-negative span.
   --  @param Instant The base instant.
   --  @param Span A non-negative duration to add.
   --  @return The later instant Instant + Span.
   function "+"
     (Instant : Monotonic_Instant; Span : Duration) return Monotonic_Instant
     with Pre => Span >= 0.0;

   --  Chronological ordering of two instants.
   function "<" (Left, Right : Monotonic_Instant) return Boolean;
   function "<=" (Left, Right : Monotonic_Instant) return Boolean;
   function ">" (Left, Right : Monotonic_Instant) return Boolean;
   function ">=" (Left, Right : Monotonic_Instant) return Boolean;

   --  The span from Earlier to Later.
   --  @param Earlier The earlier instant.
   --  @param Later The later (or equal) instant.
   --  @return Later - Earlier, always non-negative.
   function Elapsed
     (Earlier, Later : Monotonic_Instant) return Duration
     with Pre => Earlier <= Later;

   --  A network deadline: either an absolute monotonic instant by which an
   --  operation must complete, or the distinguished unbounded value. It can be
   --  built only from a Monotonic_Instant, so it is monotonic by construction
   --  (invariant NET-002); no wall-clock deadline can be expressed.
   type Deadline is private;

   --  The unbounded deadline: an operation with this deadline never times out.
   No_Deadline : constant Deadline;

   --  A deadline at a specific monotonic instant.
   --  @param Instant The instant by which the operation must complete.
   --  @return A bounded deadline at Instant.
   function Deadline_At (Instant : Monotonic_Instant) return Deadline;

   --  Whether the deadline is bounded (has an instant) rather than unbounded.
   --  @param D The deadline to inspect.
   --  @return True when D carries a concrete instant.
   function Is_Bounded (D : Deadline) return Boolean;

   --  The instant of a bounded deadline. Only valid when Is_Bounded (D).
   --  @param D The deadline to inspect.
   --  @return The instant carried by D.
   function Deadline_Instant (D : Deadline) return Monotonic_Instant
     with Pre => Is_Bounded (D);

   --  Whether the deadline has passed at the given current instant. An
   --  unbounded deadline never expires.
   --  @param D The deadline to test.
   --  @param Now The current monotonic instant.
   --  @return True when D is bounded and Now has reached its instant.
   function Is_Expired (D : Deadline; Now : Monotonic_Instant) return Boolean;

   ---------------------------------------------------------------------------
   --  Host names and EHLO identity
   ---------------------------------------------------------------------------

   --  Longest stored host name, in characters.
   Max_Host_Length : constant := 255;

   --  Longest stored TLS server name, in characters.
   Max_Server_Name_Length : constant := 255;

   --  Longest stored EHLO identity, in characters.
   Max_Ehlo_Length : constant := 255;

   --  A destination host: a DNS name or an IP-address literal, stored verbatim.
   type Host_Name is private;

   --  Build a host name from text.
   --  @param Name The DNS name or address literal (ASCII).
   --  @return The stored host name.
   function To_Host (Name : String) return Host_Name
     with Pre => Name'Length <= Max_Host_Length;

   --  The host name as text.
   --  @param Host The host name to render.
   --  @return The stored characters.
   function Host_Image (Host : Host_Name) return String;

   --  The identity a client announces in EHLO/HELO. It is an explicit endpoint
   --  property, never derived from the socket, so a client behind NAT can
   --  present the name its operator intends.
   type Ehlo_Identity is private;

   --  Build an EHLO identity from text.
   --  @param Name The client identity (a domain or an address literal).
   --  @return The stored EHLO identity.
   function To_Ehlo_Identity (Name : String) return Ehlo_Identity
     with Pre => Name'Length <= Max_Ehlo_Length;

   --  The EHLO identity as text.
   --  @param Id The identity to render.
   --  @return The stored characters.
   function Ehlo_Image (Id : Ehlo_Identity) return String;

   ---------------------------------------------------------------------------
   --  Socket addresses
   ---------------------------------------------------------------------------

   --  A resolved transport address: an IP literal of a known family together
   --  with a port. Produced by a resolver from a host name.
   type Socket_Address is private;

   --  An IPv4 socket address from its four octets and a port.
   --  @param A First octet of the dotted quad.
   --  @param B Second octet.
   --  @param C Third octet.
   --  @param D Fourth octet.
   --  @param Port The transport port.
   --  @return The IPv4 socket address.
   function Make_IPv4_Address
     (A, B, C, D : Octet; Port : Port_Number) return Socket_Address;

   --  An IPv6 socket address from its sixteen octets and a port.
   --  @param Bytes The sixteen address octets, most significant first.
   --  @param Port The transport port.
   --  @return The IPv6 socket address.
   function Make_IPv6_Address
     (Bytes : Octet_Array; Port : Port_Number) return Socket_Address
     with Pre => Bytes'Length = 16;

   --  The address family of a socket address.
   --  @param SA The socket address.
   --  @return IPv4 or IPv6.
   function Family (SA : Socket_Address) return Address_Family;

   --  The port of a socket address.
   --  @param SA The socket address.
   --  @return The transport port.
   function Port (SA : Socket_Address) return Port_Number;

   --  The canonical text literal of a socket address (dotted-quad for IPv4,
   --  colon-hex for IPv6), without the port.
   --  @param SA The socket address.
   --  @return The address literal.
   function Address_Literal (SA : Socket_Address) return String;

   ---------------------------------------------------------------------------
   --  Endpoints
   ---------------------------------------------------------------------------

   --  A destination endpoint: the logical target of a submission attempt. It
   --  bundles the host, the port, the explicit connection security mode, the
   --  EHLO identity to announce, and the TLS server name to verify against. The
   --  security mode has no default in the constructor, so it can never be
   --  inferred from the port number.
   type Endpoint is private;

   --  Build an endpoint. Security must be given explicitly.
   --  @param Host The destination host (DNS name or address literal).
   --  @param Port The destination port.
   --  @param Security The explicit connection security mode.
   --  @param Ehlo The EHLO identity to announce to the server.
   --  @param Tls_Server_Name The name to verify the TLS certificate against;
   --     defaults to the host when left empty.
   --  @return The endpoint value.
   function Make_Endpoint
     (Host            : String;
      Port            : Port_Number;
      Security        : Connection_Security;
      Ehlo            : String;
      Tls_Server_Name : String := "") return Endpoint
     with Pre => Host'Length <= Max_Host_Length
                 and then Ehlo'Length <= Max_Ehlo_Length
                 and then Tls_Server_Name'Length <= Max_Server_Name_Length;

   --  The endpoint host.
   function Endpoint_Host (E : Endpoint) return Host_Name;

   --  The endpoint port.
   function Endpoint_Port (E : Endpoint) return Port_Number;

   --  The endpoint's explicit connection security mode.
   function Endpoint_Security (E : Endpoint) return Connection_Security;

   --  The endpoint's EHLO identity.
   function Endpoint_Ehlo (E : Endpoint) return Ehlo_Identity;

   --  The endpoint's effective TLS server name (the host when none was given).
   function Endpoint_Tls_Server_Name (E : Endpoint) return String;

private

   type Monotonic_Instant is record
      T : Duration := 0.0;
   end record;

   Epoch : constant Monotonic_Instant := (T => 0.0);

   function "+"
     (Instant : Monotonic_Instant; Span : Duration) return Monotonic_Instant is
     (T => Instant.T + Span);

   function "<" (Left, Right : Monotonic_Instant) return Boolean is
     (Left.T < Right.T);
   function "<=" (Left, Right : Monotonic_Instant) return Boolean is
     (Left.T <= Right.T);
   function ">" (Left, Right : Monotonic_Instant) return Boolean is
     (Left.T > Right.T);
   function ">=" (Left, Right : Monotonic_Instant) return Boolean is
     (Left.T >= Right.T);

   function Elapsed
     (Earlier, Later : Monotonic_Instant) return Duration is
     (Later.T - Earlier.T);

   type Deadline is record
      Bounded : Boolean := False;
      At_Time : Monotonic_Instant := (T => 0.0);
   end record;

   No_Deadline : constant Deadline := (Bounded => False, At_Time => (T => 0.0));

   function Deadline_At (Instant : Monotonic_Instant) return Deadline is
     (Bounded => True, At_Time => Instant);

   function Is_Bounded (D : Deadline) return Boolean is (D.Bounded);

   function Deadline_Instant (D : Deadline) return Monotonic_Instant is
     (D.At_Time);

   function Is_Expired (D : Deadline; Now : Monotonic_Instant) return Boolean is
     (D.Bounded and then Now >= D.At_Time);

   package Host_Text is new Smtplib.Text.Bounded (Max_Host_Length);
   package Server_Text is new Smtplib.Text.Bounded (Max_Server_Name_Length);
   package Ehlo_Text is new Smtplib.Text.Bounded (Max_Ehlo_Length);

   type Host_Name is record
      Value : Host_Text.Bounded_String := Host_Text.Empty;
   end record;

   function To_Host (Name : String) return Host_Name is
     (Value => Host_Text.Of_String (Name));

   function Host_Image (Host : Host_Name) return String is
     (Host_Text.To_String (Host.Value));

   type Ehlo_Identity is record
      Value : Ehlo_Text.Bounded_String := Ehlo_Text.Empty;
   end record;

   function To_Ehlo_Identity (Name : String) return Ehlo_Identity is
     (Value => Ehlo_Text.Of_String (Name));

   function Ehlo_Image (Id : Ehlo_Identity) return String is
     (Ehlo_Text.To_String (Id.Value));

   type Address_Octets is array (1 .. 16) of Octet;

   type Socket_Address is record
      Fam   : Address_Family := IPv4;
      Bytes : Address_Octets := [others => 0];
      Prt   : Port_Number    := 1;
   end record;

   function Family (SA : Socket_Address) return Address_Family is (SA.Fam);
   function Port (SA : Socket_Address) return Port_Number is (SA.Prt);

   type Endpoint is record
      Host_V    : Host_Text.Bounded_String   := Host_Text.Empty;
      Port_V    : Port_Number                 := 1;
      Security  : Connection_Security         := Plaintext;
      Ehlo_V    : Ehlo_Text.Bounded_String    := Ehlo_Text.Empty;
      Tls_Name  : Server_Text.Bounded_String  := Server_Text.Empty;
   end record;

   function Endpoint_Host (E : Endpoint) return Host_Name is
     (Value => E.Host_V);
   function Endpoint_Port (E : Endpoint) return Port_Number is (E.Port_V);
   function Endpoint_Security (E : Endpoint) return Connection_Security is
     (E.Security);
   function Endpoint_Ehlo (E : Endpoint) return Ehlo_Identity is
     (Value => E.Ehlo_V);

end Smtplib.Network;
