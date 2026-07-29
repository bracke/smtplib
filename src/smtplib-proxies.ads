--  Smtplib.Proxies -- bounded, hostile-input-aware proxy tunnel negotiators
--  (section 16).
--
--  A proxy carries the TCP connection to the SMTP server through an intermediary
--  by one of two mechanisms: an HTTP CONNECT tunnel or a SOCKS5 tunnel. Both are
--  implemented here as bounded negotiators over an already-open Connection --
--  never as a dependency on a general HTTP client or SOCKS library. Each writes
--  a small request, reads a strictly bounded reply, and either reports the tunnel
--  established or fails with a structured error; malformed, rejected, and
--  over-length replies are refused rather than accumulated.
--
--  Two security rules are embodied here. Proxy credentials are never placed in
--  an error, a warning, or any diagnostic: the settings expose only whether
--  credentials are present, never their text, and every failure this package
--  produces is credential-free (invariant PROXY-001). And HTTP Basic
--  authentication over an UNENCRYPTED proxy connection is refused unless the
--  caller explicitly opts in through Allow_Basic_Over_Cleartext, since it would
--  otherwise send a reusable secret in the clear (invariant PROXY-002).
--
--  When the full stack is TCP -> TLS-to-proxy -> CONNECT tunnel -> TLS-to-SMTP
--  -> SMTP, the two TLS sessions are kept distinct: the proxy's own transport
--  security lives in these settings, while the SMTP server's TLS lives in a
--  separate Smtplib.Tls.Tls_Settings.
with Smtplib.Errors;
with Smtplib.Network;
with Smtplib.Network.Connections;
with Smtplib.Results;
with Smtplib.Text;
with Smtplib.Unsafe;

package Smtplib.Proxies is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Storage ceilings
   ---------------------------------------------------------------------------

   --  Longest stored proxy host, in characters.
   Max_Proxy_Host_Length : constant := 255;

   --  Longest stored proxy username / password, in characters.
   Max_Credential_Length : constant := 255;

   --  Longest stored / sent target domain, in characters (SOCKS5 caps it at
   --  255, and an HTTP authority stays within the same bound here).
   Max_Target_Domain_Length : constant := 255;

   --  The most octets an HTTP CONNECT response (status line plus headers up to
   --  the blank line) may occupy before it is rejected as over-length.
   Max_Http_Response : constant := 4_096;

   --  The most octets a SOCKS5 reply may occupy (4-byte header + a 1-byte
   --  length + a 255-byte domain + 2-byte port, with margin).
   Max_Socks5_Reply : constant := 512;

   ---------------------------------------------------------------------------
   --  Settings enumerations
   ---------------------------------------------------------------------------

   --  Which proxy mechanism (if any) is in effect.
   type Proxy_Kind is (No_Proxy, Http_Connect, Socks5);

   --  Where the target name is resolved: locally (the client resolves and sends
   --  an IP) or by the proxy (the client sends the domain, the proxy resolves).
   type Dns_Mode is (Local_Dns, Proxy_Dns);

   --  Which proxy authentication scheme to offer.
   type Proxy_Auth_Kind is (No_Proxy_Auth, Username_Password);

   ---------------------------------------------------------------------------
   --  Proxy_Settings -- an immutable proxy configuration
   ---------------------------------------------------------------------------

   --  An immutable proxy configuration. Credentials, if present, are held
   --  privately and never exposed as text (invariant PROXY-001).
   type Proxy_Settings is private;

   --  Build a proxy configuration.
   --  @param Kind The proxy mechanism.
   --  @param Host The proxy host (DNS name or address literal).
   --  @param Port The proxy port.
   --  @param Dns Whether the client or the proxy resolves the target name.
   --  @param Auth The authentication scheme to offer.
   --  @param Username The proxy username (used only when Auth is
   --     Username_Password); held privately.
   --  @param Password The proxy password; held privately, never rendered.
   --  @param Transport_Security The proxy's own transport security mode
   --     (Plaintext, Starttls, or Implicit_Tls) -- distinct from the SMTP
   --     server's TLS.
   --  @param Allow_Basic_Over_Cleartext Explicit opt-in to send HTTP Basic
   --     credentials over an unencrypted proxy connection (invariant PROXY-002).
   --  @return The proxy configuration.
   function Make_Proxy_Settings
     (Kind                       : Proxy_Kind;
      Host                       : String := "";
      Port                       : Port_Number := 1_080;
      Dns                        : Dns_Mode := Proxy_Dns;
      Auth                       : Proxy_Auth_Kind := No_Proxy_Auth;
      Username                   : String := "";
      Password                   : String := "";
      Transport_Security         : Network.Connection_Security :=
        Network.Plaintext;
      Allow_Basic_Over_Cleartext : Boolean := False) return Proxy_Settings
     with Pre =>
       Host'Length <= Max_Proxy_Host_Length
       and then Username'Length <= Max_Credential_Length
       and then Password'Length <= Max_Credential_Length
       and then (if Kind /= No_Proxy then Host'Length > 0)
       and then (if Auth = Username_Password then Username'Length > 0);

   --  The proxy mechanism.
   function Kind (S : Proxy_Settings) return Proxy_Kind;

   --  The proxy host.
   function Host (S : Proxy_Settings) return String;

   --  The proxy port.
   function Port (S : Proxy_Settings) return Port_Number;

   --  Where the target name is resolved.
   function Dns (S : Proxy_Settings) return Dns_Mode;

   --  The configured authentication scheme.
   function Auth (S : Proxy_Settings) return Proxy_Auth_Kind;

   --  Whether a username/password pair is configured. The credentials
   --  themselves are never exposed (invariant PROXY-001).
   function Has_Credentials (S : Proxy_Settings) return Boolean;

   --  The proxy's own transport security mode.
   function Transport_Security
     (S : Proxy_Settings) return Network.Connection_Security;

   --  Whether HTTP Basic over an unencrypted proxy connection is permitted.
   function Allows_Basic_Over_Cleartext (S : Proxy_Settings) return Boolean;

   --  The unsafe choices these settings record. When Basic-over-cleartext is
   --  permitted the set carries Proxy_Basic_Over_Cleartext, so the opt-in stays
   --  traceable through the configuration and result layers (section 45,
   --  consolidated from the Phase-13 local flag). Empty for a safe configuration.
   function Unsafe_Choices
     (S : Proxy_Settings) return Smtplib.Unsafe.Unsafe_Choice_Set;

   ---------------------------------------------------------------------------
   --  Proxy_Target -- the destination to tunnel to
   ---------------------------------------------------------------------------

   --  The kind of destination address the tunnel carries.
   type Target_Kind is (Domain_Target, IPv4_Target, IPv6_Target);

   --  An immutable tunnel destination: a domain name or an IP literal, plus a
   --  port.
   type Proxy_Target is private;

   --  A domain-name destination.
   --  @param Name The destination domain.
   --  @param Port The destination port.
   --  @return The target value.
   function Domain_Destination
     (Name : String; Port : Port_Number) return Proxy_Target
     with Pre => Name'Length in 1 .. Max_Target_Domain_Length;

   --  An IPv4 destination from its four octets.
   function IPv4_Destination
     (A, B, C, D : Octet; Port : Port_Number) return Proxy_Target;

   --  An IPv6 destination from its sixteen octets, most significant first.
   function IPv6_Destination
     (Bytes : Octet_Array; Port : Port_Number) return Proxy_Target
     with Pre => Bytes'Length = 16;

   --  The destination kind.
   function Target_Kind_Of (T : Proxy_Target) return Target_Kind;

   --  The destination port.
   function Target_Port (T : Proxy_Target) return Port_Number;

   --  The destination domain. Only valid for a domain target.
   function Target_Domain (T : Proxy_Target) return String
     with Pre => Target_Kind_Of (T) = Domain_Target;

   ---------------------------------------------------------------------------
   --  Tunnel outcome and result
   ---------------------------------------------------------------------------

   --  The disposition of a tunnel negotiation.
   type Tunnel_Outcome is
     (Tunnel_Established,      --  The tunnel is open to the target.
      Tunnel_Rejected,        --  The proxy refused the request (non-2xx / rep).
      Tunnel_Malformed,       --  The reply was malformed or over-length.
      Tunnel_Auth_Refused,    --  Proxy authentication failed or no method matched.
      Tunnel_Policy_Refused,  --  HTTP Basic over cleartext without the opt-in.
      Tunnel_Config_Error,    --  The request is inconsistent (domain/Local_Dns).
      Tunnel_Transport_Error);  --  The underlying connection failed.

   --  The immutable result of a tunnel negotiation. On failure it carries a
   --  structured, credential-free error.
   type Tunnel_Result is private;

   --  Whether the tunnel is established.
   function Is_Established (R : Tunnel_Result) return Boolean;

   --  The negotiation disposition.
   function Outcome (R : Tunnel_Result) return Tunnel_Outcome;

   --  The structured failure. Only valid when the tunnel was not established.
   function Error (R : Tunnel_Result) return Smtplib.Errors.Error
     with Pre => not Is_Established (R);

   --  Warnings gathered during the negotiation.
   function Warnings (R : Tunnel_Result) return Smtplib.Results.Warning_List;

   ---------------------------------------------------------------------------
   --  The negotiators
   ---------------------------------------------------------------------------

   --  Negotiate an HTTP CONNECT tunnel to Target over Conn. Sends a single
   --  CONNECT request (with a Host header, and a Proxy-Authorization: Basic
   --  header when credentials are configured and permitted), then parses one
   --  bounded status line and header block, requiring a 2xx status. A non-2xx,
   --  malformed, or over-length response is refused. Credentials never appear in
   --  any error (invariant PROXY-001); Basic over cleartext is refused without
   --  the explicit opt-in (invariant PROXY-002).
   --  @param Conn The open connection to the proxy.
   --  @param Settings The proxy configuration (Kind must be Http_Connect).
   --  @param Target The destination to tunnel to.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Result The negotiation result.
   procedure Http_Connect_Tunnel
     (Conn     : in out Network.Connections.Connection'Class;
      Settings : Proxy_Settings;
      Target   : Proxy_Target;
      Context  : Network.Connections.Operation_Context;
      Result   : out Tunnel_Result)
     with Pre => Kind (Settings) = Http_Connect;

   --  Negotiate a SOCKS5 tunnel to Target over Conn. Performs the greeting
   --  (offering no-auth, and username/password when configured), the RFC 1929
   --  user/pass sub-negotiation when the proxy selects it, and a CONNECT request
   --  for an IPv4, IPv6, or domain target. Under Local_Dns a domain target is a
   --  configuration error (the caller must resolve first); under Proxy_Dns the
   --  domain is sent for the proxy to resolve. Every reply is bounded and a
   --  malformed, rejected, or over-length reply is refused. Credentials never
   --  appear in any error (invariant PROXY-001).
   --  @param Conn The open connection to the proxy.
   --  @param Settings The proxy configuration (Kind must be Socks5).
   --  @param Target The destination to tunnel to.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Result The negotiation result.
   procedure Socks5_Tunnel
     (Conn     : in out Network.Connections.Connection'Class;
      Settings : Proxy_Settings;
      Target   : Proxy_Target;
      Context  : Network.Connections.Operation_Context;
      Result   : out Tunnel_Result)
     with Pre => Kind (Settings) = Socks5;

private

   package Host_Text is new Smtplib.Text.Bounded (Max_Proxy_Host_Length);
   package Cred_Text is new Smtplib.Text.Bounded (Max_Credential_Length);
   package Domain_Text is new Smtplib.Text.Bounded (Max_Target_Domain_Length);

   type Proxy_Settings is record
      The_Kind      : Proxy_Kind := No_Proxy;
      The_Host      : Host_Text.Bounded_String := Host_Text.Empty;
      The_Port      : Port_Number := 1_080;
      The_Dns       : Dns_Mode := Proxy_Dns;
      The_Auth      : Proxy_Auth_Kind := No_Proxy_Auth;
      User          : Cred_Text.Bounded_String := Cred_Text.Empty;
      Pass          : Cred_Text.Bounded_String := Cred_Text.Empty;
      Transport     : Network.Connection_Security := Network.Plaintext;
      --  The Phase-13 Basic-over-cleartext opt-in, consolidated as a traceable
      --  unsafe choice (Proxy_Basic_Over_Cleartext) in place of the local flag.
      Unsafe_Set    : Smtplib.Unsafe.Unsafe_Choice_Set :=
        Smtplib.Unsafe.No_Unsafe_Choices;
   end record;

   type Addr_Octets is array (1 .. 16) of Octet;

   type Proxy_Target (Kind : Target_Kind := Domain_Target) is record
      The_Port : Port_Number := 1;
      case Kind is
         when Domain_Target =>
            Domain : Domain_Text.Bounded_String := Domain_Text.Empty;
         when IPv4_Target | IPv6_Target =>
            Octets : Addr_Octets := [others => 0];
      end case;
   end record;

   type Tunnel_Result is record
      Established : Boolean := False;
      The_Outcome : Tunnel_Outcome := Tunnel_Transport_Error;
      Err         : Smtplib.Errors.Error := Smtplib.Errors.Make
        (Kind        => Smtplib.Errors.Internal_Error,
         Domain      => Smtplib.Errors.Proxy_Domain,
         Phase       => Smtplib.Errors.Proxy_Phase,
         Message_Key => "smtplib.proxy.uninitialized");
      Notes       : Smtplib.Results.Warning_List :=
        Smtplib.Results.No_Warnings;
   end record;

   function Kind (S : Proxy_Settings) return Proxy_Kind is (S.The_Kind);
   function Host (S : Proxy_Settings) return String is
     (Host_Text.To_String (S.The_Host));
   function Port (S : Proxy_Settings) return Port_Number is (S.The_Port);
   function Dns (S : Proxy_Settings) return Dns_Mode is (S.The_Dns);
   function Auth (S : Proxy_Settings) return Proxy_Auth_Kind is (S.The_Auth);
   function Has_Credentials (S : Proxy_Settings) return Boolean is
     (not Cred_Text.Is_Empty (S.User));
   function Transport_Security
     (S : Proxy_Settings) return Network.Connection_Security is (S.Transport);
   function Allows_Basic_Over_Cleartext (S : Proxy_Settings) return Boolean is
     (Smtplib.Unsafe.Contains
        (S.Unsafe_Set, Smtplib.Unsafe.Proxy_Basic_Over_Cleartext));
   function Unsafe_Choices
     (S : Proxy_Settings) return Smtplib.Unsafe.Unsafe_Choice_Set is
     (S.Unsafe_Set);

   function Target_Kind_Of (T : Proxy_Target) return Target_Kind is (T.Kind);
   function Target_Port (T : Proxy_Target) return Port_Number is
     (T.The_Port);
   function Target_Domain (T : Proxy_Target) return String is
     (Domain_Text.To_String (T.Domain));

   function Is_Established (R : Tunnel_Result) return Boolean is
     (R.Established);
   function Outcome (R : Tunnel_Result) return Tunnel_Outcome is
     (R.The_Outcome);
   function Error (R : Tunnel_Result) return Smtplib.Errors.Error is (R.Err);
   function Warnings (R : Tunnel_Result) return Smtplib.Results.Warning_List is
     (R.Notes);

end Smtplib.Proxies;
