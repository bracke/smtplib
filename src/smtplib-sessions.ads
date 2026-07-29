--  Smtplib.Sessions -- the SMTP session engine: connect/open orchestration,
--  in-session operations (reset, noop, quit), and reuse classification
--  (sections 27, 28, 36, 37).
--
--  A Session is the exclusive-owner limited value that drives the
--  Protocol.State_Machine over a live Network.Connection. It holds the
--  connection, the current EHLO capability snapshot, the TLS handshake metadata,
--  and the authentication state, and exactly ONE task operates it at a time (the
--  connection interface performs no locking and assumes that discipline). The
--  Session is limited: it is never copied or assigned, so ownership of the live
--  connection is unique (invariant NET-001).
--
--  Opening a session (section 28) runs an ordered sequence -- local validation,
--  DNS resolution, bounded address racing, proxy negotiation, implicit TLS,
--  greeting, EHLO, STARTTLS, post-TLS EHLO, optional automatic authentication,
--  ready -- with a phase-specific timeout (section 36) and a cancellation check
--  at each step, accumulating a connection-attempt history. Every layer this
--  engine wires together (network resolution/racing/connection, proxies, TLS and
--  the STARTTLS orchestration, the protocol state machine and reply parser,
--  capabilities, and the authentication engine) is injected through the seams
--  those phases declared; this package adds no new transport or cryptography.
--
--  Two open-ordering rules are enforced structurally. The EHLO identity is a
--  typed value the caller supplies (Network.Ehlo_Identity on the endpoint); the
--  engine never derives a hostname by reverse DNS and never invents a
--  privacy-sensitive name. And automatic authentication happens ONLY after the
--  final post-TLS EHLO (invariant SMTP-OPEN-001): the state machine refuses AUTH
--  from any state other than the Ready reached after that last EHLO, so the auth
--  engine is invoked only there.
--
--  Reuse classification (section 37) is safety-critical. After any operation the
--  session is classified Reusable, Reusable_After_Reset, Must_Reconnect, or
--  Closed; a session whose protocol position could have diverged from the peer's
--  is NEVER classified Reusable (invariant SMTP-REUSE-001) -- when in doubt the
--  classification is downgraded to Must_Reconnect or Closed.
with Smtplib.Authentication;
with Smtplib.Capabilities;
with Smtplib.Errors;
with Smtplib.Extensions;
with Smtplib.Limits;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Connectors;
with Smtplib.Network.Resolution;
with Smtplib.Protocol.State_Machine;
with Smtplib.Protocol_Replies;
with Smtplib.Proxies;
with Smtplib.Results;
with Smtplib.Tls;

package Smtplib.Sessions is

   package Net renames Smtplib.Network;
   package Clocks renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Connectors renames Smtplib.Network.Connectors;
   package Resolution renames Smtplib.Network.Resolution;
   package Caps renames Smtplib.Capabilities;
   package SM renames Smtplib.Protocol.State_Machine;
   package PR renames Smtplib.Protocol_Replies;
   package Auth renames Smtplib.Authentication;

   ---------------------------------------------------------------------------
   --  Open phases (section 28)
   ---------------------------------------------------------------------------

   --  The ordered phases Open passes through. On success the reached phase is
   --  Phase_Ready; on failure it names the phase that failed, so a caller can
   --  attribute a structured error to exactly the step that produced it.
   type Open_Phase is
     (Phase_Local_Validation,  --  endpoint / settings sanity
      Phase_Resolution,        --  DNS resolution through the Resolver seam
      Phase_Racing,            --  bounded address racing
      Phase_Proxy,             --  HTTP CONNECT / SOCKS5 negotiation
      Phase_Implicit_Tls,      --  implicit-TLS handshake (SMTPS)
      Phase_Greeting,          --  the 220 server greeting
      Phase_Ehlo,              --  EHLO (or the HELO fallback) + capabilities
      Phase_Starttls,          --  STARTTLS upgrade
      Phase_Post_Tls_Ehlo,     --  the fresh post-TLS capability generation
      Phase_Authentication,    --  optional automatic authentication
      Phase_Ready);            --  the session is ready for a transaction

   ---------------------------------------------------------------------------
   --  Phase-specific timeouts (section 36)
   ---------------------------------------------------------------------------

   --  The per-phase timeout spans. Each bounds one blocking step: the engine
   --  derives a phase deadline from the operation context's clock (when one is
   --  attached) so no single phase can block past its span. A span is applied
   --  only when the context carries a clock; otherwise the context's own
   --  deadline governs.
   type Phase_Timeouts is record
      Resolution     : Duration := 30.0;
      Connect        : Duration := 30.0;
      Proxy          : Duration := 30.0;
      Tls            : Duration := 30.0;
      Greeting       : Duration := 60.0;
      Ehlo           : Duration := 30.0;
      Authentication : Duration := 30.0;
      Reset          : Duration := 30.0;
      Quit           : Duration := 10.0;
   end record;

   --  The default phase timeouts.
   Default_Timeouts : constant Phase_Timeouts := (others => <>);

   ---------------------------------------------------------------------------
   --  Session configuration
   ---------------------------------------------------------------------------

   --  The immutable inputs of an open. Built once through Make_Config and read
   --  by Open; never mutated in place. The endpoint carries the typed EHLO
   --  identity (never derived by reverse DNS) and the explicit connection
   --  security mode (never inferred from the port).
   type Session_Config is private;

   --  Build a session configuration.
   --  @param Endpoint The destination (host, port, explicit security mode, the
   --     typed EHLO identity, TLS server name).
   --  @param Tls_Settings The TLS configuration to enforce for implicit TLS and
   --     for the STARTTLS upgrade.
   --  @param Starttls The STARTTLS policy applied when the endpoint security is
   --     Starttls (Disabled, Opportunistic, or Required).
   --  @param Proxy The proxy configuration; Kind No_Proxy skips proxy
   --     negotiation.
   --  @param Family The address-family preference for resolution.
   --  @param Auto_Authenticate Whether to authenticate automatically after the
   --     final post-TLS EHLO (requires a credential provider and random source).
   --  @param Auth_Policy The mechanism-selection policy for automatic auth.
   --  @param Allow_Helo_Fallback Whether a rejected EHLO may fall back to HELO
   --     (disabled by default; when used it disables extension features, emits a
   --     warning, and is refused when it would weaken a TLS or auth requirement).
   --  @param Mode The multiline reply strictness mode.
   --  @param Timeouts The phase-specific timeout spans.
   --  @return The configuration value.
   function Make_Config
     (Endpoint          : Net.Endpoint;
      Tls_Settings      : Smtplib.Tls.Tls_Settings := Smtplib.Tls.Make_Settings;
      Starttls          : Smtplib.Tls.Starttls_Policy :=
        Smtplib.Tls.Opportunistic;
      Proxy             : Proxies.Proxy_Settings :=
        Proxies.Make_Proxy_Settings (Proxies.No_Proxy);
      Family            : Net.Family_Preference := Net.No_Preference;
      Auto_Authenticate : Boolean := False;
      Auth_Policy       : Auth.Selection_Policy := Auth.Default_Policy;
      Allow_Helo_Fallback : Boolean := False;
      Mode              : PR.Parse_Mode := PR.Strict;
      Timeouts          : Phase_Timeouts := Default_Timeouts)
      return Session_Config;

   ---------------------------------------------------------------------------
   --  Injected backends (the seams the earlier phases declared)
   ---------------------------------------------------------------------------

   --  The live backend objects Open drives: the name resolver, the connector,
   --  the TLS backend, and -- for automatic authentication -- a credential
   --  provider and a random source, plus the address-racing driver. All are
   --  held by access (they are shared, live, limited objects); a null facility
   --  is simply not exercised. Built through Make_Backends so stack-local test
   --  doubles can be attached through access parameters.
   type Session_Backends is private;

   --  Assemble the backend set.
   --  @param Resolver The name resolver (required).
   --  @param Connector The single-address connector (required).
   --  @param Tls_Backend The TLS backend (required for implicit TLS / STARTTLS).
   --  @param Provider The on-demand credential provider (required for auto-auth).
   --  @param Random The random source for mechanism nonces (required for
   --     auto-auth).
   --  @param Driver The address-racing driver (the sequential reference driver
   --     by default).
   --  @return The assembled backends.
   function Make_Backends
     (Resolver    : access Resolution.Resolver'Class;
      Connector   : access Connectors.Connector'Class;
      Tls_Backend : access Smtplib.Tls.Tls_Backend'Class := null;
      Provider    : access Auth.Credential_Provider'Class := null;
      Random      : access Smtplib.Extensions.Random_Source'Class := null;
      Driver      : Connectors.Race_Driver := Connectors.Sequential_Driver)
      return Session_Backends;

   ---------------------------------------------------------------------------
   --  The open result (section 28)
   ---------------------------------------------------------------------------

   --  The immutable outcome of an open. It reports whether the session opened,
   --  which phase was reached (or failed), the structured error on failure, the
   --  warnings gathered, the reusability an open failure leaves, and the
   --  connection-attempt history accumulated during resolution and racing.
   type Open_Result is private;

   --  Whether the session opened and is ready for a transaction.
   function Is_Open (R : Open_Result) return Boolean;

   --  The phase reached (Phase_Ready on success; the failing phase otherwise).
   function Reached_Phase (R : Open_Result) return Open_Phase;

   --  The structured failure. Only valid when the open did not succeed.
   function Error (R : Open_Result) return Errors.Error
     with Pre => not Is_Open (R);

   --  The warnings gathered during the open (for example Helo_Fallback_Used).
   function Warnings (R : Open_Result) return Results.Warning_List;

   --  The reusability a failed open leaves. A failed open never leaves a
   --  reusable session (invariant SMTP-REUSE-001): it is Must_Reconnect or
   --  Closed. On success it is Reusable.
   function Reusability (R : Open_Result) return Session_Reusability;

   --  How many connection attempts were recorded.
   function Attempt_Count (R : Open_Result) return Natural;

   --  The address of the attempt at Index (one-based, in racing order).
   function Attempt_Address
     (R : Open_Result; Index : Positive) return Net.Socket_Address
     with Pre => Index <= Attempt_Count (R);

   --  The connect outcome of the attempt at Index.
   function Attempt_Status
     (R : Open_Result; Index : Positive) return Connectors.Connect_Status
     with Pre => Index <= Attempt_Count (R);

   ---------------------------------------------------------------------------
   --  The session
   ---------------------------------------------------------------------------

   --  An exclusive-owner SMTP session. Limited: never copied or assigned, so it
   --  has exactly one logical owner and one task operates it at a time.
   type Session is limited private;

   --  Open a session against Config, driving Backends, honouring Context.
   --
   --  Performs, IN ORDER, each with a phase-specific timeout and a cancellation
   --  check: local validation; DNS resolution; bounded address racing; proxy
   --  negotiation (if configured); implicit TLS (if the endpoint security is
   --  Implicit_Tls); the 220 greeting; EHLO with the typed identity (or, if
   --  enabled and it would not weaken TLS/auth, the HELO fallback); STARTTLS (if
   --  the endpoint security is Starttls, via the fail-closed orchestration);
   --  the post-TLS EHLO; optional automatic authentication ONLY now, after the
   --  final post-TLS EHLO (invariant SMTP-OPEN-001); and finally the ready
   --  state. On any failure the session is left closed and not reusable, and
   --  Result names the failing phase and carries the structured error and the
   --  attempt history.
   --  @param Sess The session, initialised in place.
   --  @param Config The immutable open configuration.
   --  @param Backends The injected backend seams.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Result The immutable open outcome.
   procedure Open
     (Sess     : in out Session;
      Config   : Session_Config;
      Backends : Session_Backends;
      Context  : Clocks.Operation_Context;
      Result   : out Open_Result);

   ---------------------------------------------------------------------------
   --  Session inspection
   ---------------------------------------------------------------------------

   --  Whether the session holds a live connection and is not failed or closed.
   function Is_Open (Sess : Session) return Boolean;

   --  The coarse public protocol state (section 27).
   function Coarse_State (Sess : Session) return SM.Session_State;

   --  The current capability snapshot (post-TLS after a STARTTLS upgrade).
   function Capabilities (Sess : Session) return Caps.Capability_Set;

   --  Whether TLS is active on the connection.
   function Tls_Active (Sess : Session) return Boolean;

   --  The TLS handshake metadata (No_Metadata when TLS is not active).
   function Tls_Metadata (Sess : Session) return Smtplib.Tls.Tls_Metadata;

   --  Whether the session authenticated successfully.
   function Is_Authenticated (Sess : Session) return Boolean;

   --  Whether the session negotiated over the HELO fallback (extension features
   --  disabled).
   function Used_Helo_Fallback (Sess : Session) return Boolean;

   --  The server host the session is connected to.
   function Server_Host (Sess : Session) return String;

   --  The current reusability classification (section 37).
   function Reusability (Sess : Session) return Session_Reusability;

   --  The warnings gathered over the session's lifetime.
   function Warnings (Sess : Session) return Results.Warning_List;

   --  The live connection reference, for the transaction engine that drives a
   --  message over the open session. Null when the session is not open.
   function Connection (Sess : Session) return Conns.Connection_Reference;

   ---------------------------------------------------------------------------
   --  Session operations (section 37)
   ---------------------------------------------------------------------------

   --  The immutable outcome of a session operation (Reset, Noop, Quit). It
   --  carries success, a structured error on failure, the resulting reusability,
   --  and any warnings.
   type Operation_Result is private;

   --  Whether the operation succeeded.
   function Is_Success (R : Operation_Result) return Boolean;

   --  The structured failure. Only valid on failure.
   function Error (R : Operation_Result) return Errors.Error
     with Pre => not Is_Success (R);

   --  The reusability the operation leaves the session in.
   function Reusability (R : Operation_Result) return Session_Reusability;

   --  The operation's warnings.
   function Warnings (R : Operation_Result) return Results.Warning_List;

   --  Send RSET when the protocol state safely allows it, returning the session
   --  to a ready state for the next transaction. The state machine rejects RSET
   --  from a state where it is unsafe (for example mid-DATA) before any byte is
   --  written (invariant SMTP-001). A positive reply leaves the session Reusable;
   --  a malformed, negative, timed-out, or lost reply desynchronizes it and
   --  leaves it Must_Reconnect (never Reusable).
   --  @param Sess The session, advanced in place.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Result The operation outcome.
   procedure Reset
     (Sess    : in out Session;
      Context : Clocks.Operation_Context;
      Result  : out Operation_Result);

   --  Send NOOP and read its reply. A malformed, timed-out, or lost reply
   --  desynchronizes the session.
   --  @param Sess The session, advanced in place.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Result The operation outcome.
   procedure Noop
     (Sess    : in out Session;
      Context : Clocks.Operation_Context;
      Result  : out Operation_Result);

   --  Send QUIT, read its reply, and close the connection. The session is left
   --  Closed regardless of the reply.
   --  @param Sess The session, advanced in place.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Result The operation outcome.
   procedure Quit
     (Sess    : in out Session;
      Context : Clocks.Operation_Context;
      Result  : out Operation_Result);

   --  Close the connection without a QUIT exchange and mark the session Closed.
   --  Idempotent.
   --  @param Sess The session, closed in place.
   procedure Close (Sess : in out Session);

   ---------------------------------------------------------------------------
   --  Reuse classification (section 37) -- SAFETY-CRITICAL
   ---------------------------------------------------------------------------

   --  The concerns that force a reconnect. Any concern set means the session's
   --  protocol position may have diverged from the peer's, so the session is
   --  never classified Reusable (invariant SMTP-REUSE-001).
   type Reuse_Signal is record
      Malformed_Reply     : Boolean := False;  --  a reply failed to parse
      Unexpected_Sequence : Boolean := False;  --  a reply the state cannot take
      Tls_Failure         : Boolean := False;  --  a TLS handshake/upgrade failed
      Connection_Lost     : Boolean := False;  --  the transport closed/failed
      Uncertain_Timeout   : Boolean := False;  --  a timeout with uncertain sync
      Content_Cancelled   : Boolean := False;  --  cancel during content transfer
      Server_421          : Boolean := False;  --  a server 421 shutdown
      Unknown_Acceptance  : Boolean := False;  --  delivery acceptance unknown
   end record;

   --  No reuse concern: the session's synchronization is not in doubt.
   No_Reuse_Concern : constant Reuse_Signal := (others => False);

   --  Classify a session for reuse after an operation (section 37).
   --
   --  The invariant: a desynchronized or uncertain session is NEVER Reusable
   --  (SMTP-REUSE-001). A closed session is Closed. Any Reuse_Signal concern --
   --  a malformed reply, an unexpected sequence, a TLS failure, connection loss,
   --  an uncertain timeout, a content-transfer cancellation, a server 421, or an
   --  unknown acceptance -- forces Must_Reconnect, as does an outstanding reply
   --  (a command whose reply has not settled) or a failed protocol state. Only a
   --  known-synchronized session is Reusable (Ready) or Reusable_After_Reset (an
   --  open transaction a safe RSET can clear); every other state is
   --  Must_Reconnect.
   --  @param M The current protocol machine.
   --  @param Signal The reuse concerns observed.
   --  @return The safe reusability classification.
   function Classify
     (M      : SM.Machine;
      Signal : Reuse_Signal := No_Reuse_Concern) return Session_Reusability;

private

   ---------------------------------------------------------------------------
   --  Configuration
   ---------------------------------------------------------------------------

   type Session_Config is record
      Endpoint            : Net.Endpoint;
      Tls_Settings        : Smtplib.Tls.Tls_Settings := Smtplib.Tls.Make_Settings;
      Starttls_Pol        : Smtplib.Tls.Starttls_Policy := Smtplib.Tls.Opportunistic;
      Proxy               : Proxies.Proxy_Settings :=
        Proxies.Make_Proxy_Settings (Proxies.No_Proxy);
      Family              : Net.Family_Preference := Net.No_Preference;
      Auto_Authenticate   : Boolean := False;
      Auth_Policy         : Auth.Selection_Policy := Auth.Default_Policy;
      Allow_Helo_Fallback : Boolean := False;
      Mode                : PR.Parse_Mode := PR.Strict;
      Timeouts            : Phase_Timeouts := Default_Timeouts;
   end record;

   ---------------------------------------------------------------------------
   --  Backends
   ---------------------------------------------------------------------------

   type Session_Backends is record
      Resolver    : access Resolution.Resolver'Class := null;
      Connector   : access Connectors.Connector'Class := null;
      Tls_Backend : access Smtplib.Tls.Tls_Backend'Class := null;
      Provider    : access Auth.Credential_Provider'Class := null;
      Random      : access Smtplib.Extensions.Random_Source'Class := null;
      Driver      : Connectors.Race_Driver := Connectors.Sequential_Driver;
   end record;

   ---------------------------------------------------------------------------
   --  Attempt history
   ---------------------------------------------------------------------------

   Max_Attempts_Recorded : constant := Resolution.Max_Resolved_Addresses;

   subtype Attempt_Index is Positive range 1 .. Max_Attempts_Recorded;
   subtype Attempt_Range is Natural range 0 .. Max_Attempts_Recorded;

   type Attempt_Record is record
      Addr : Net.Socket_Address;
      Stat : Connectors.Connect_Status := Connectors.Connect_Failed;
   end record;

   type Attempt_Array is array (Attempt_Index) of Attempt_Record;

   ---------------------------------------------------------------------------
   --  Open result
   ---------------------------------------------------------------------------

   function Default_Error return Errors.Error is
     (Errors.Make
        (Kind        => Errors.Internal_Error,
         Domain      => Errors.Internal_Domain,
         Phase       => Errors.Configuration_Phase,
         Message_Key => "smtplib.session.uninitialized"));

   type Open_Result is record
      Opened   : Boolean := False;
      Phase    : Open_Phase := Phase_Local_Validation;
      Err      : Errors.Error := Default_Error;
      Reuse    : Session_Reusability := Must_Reconnect;
      Notes    : Results.Warning_List := Results.No_Warnings;
      Count    : Attempt_Range := 0;
      Attempts : Attempt_Array := [others => <>];
   end record;

   function Is_Open (R : Open_Result) return Boolean is (R.Opened);
   function Reached_Phase (R : Open_Result) return Open_Phase is (R.Phase);
   function Error (R : Open_Result) return Errors.Error is (R.Err);
   function Warnings (R : Open_Result) return Results.Warning_List is (R.Notes);
   function Reusability (R : Open_Result) return Session_Reusability is (R.Reuse);
   function Attempt_Count (R : Open_Result) return Natural is (R.Count);
   function Attempt_Address
     (R : Open_Result; Index : Positive) return Net.Socket_Address is
     (R.Attempts (Index).Addr);
   function Attempt_Status
     (R : Open_Result; Index : Positive) return Connectors.Connect_Status is
     (R.Attempts (Index).Stat);

   ---------------------------------------------------------------------------
   --  Operation result
   ---------------------------------------------------------------------------

   type Operation_Result is record
      Ok    : Boolean := False;
      Err   : Errors.Error := Default_Error;
      Reuse : Session_Reusability := Must_Reconnect;
      Notes : Results.Warning_List := Results.No_Warnings;
   end record;

   function Is_Success (R : Operation_Result) return Boolean is (R.Ok);
   function Error (R : Operation_Result) return Errors.Error is (R.Err);
   function Reusability (R : Operation_Result) return Session_Reusability is
     (R.Reuse);
   function Warnings (R : Operation_Result) return Results.Warning_List is
     (R.Notes);

   ---------------------------------------------------------------------------
   --  Session
   ---------------------------------------------------------------------------

   type Session is limited record
      Conn      : Conns.Connection_Reference := null;
      Mach      : SM.Machine := SM.Initial;
      Cap_Set   : Caps.Capability_Set := Caps.Empty;
      Meta      : Smtplib.Tls.Tls_Metadata := Smtplib.Tls.No_Metadata;
      Has_Tls   : Boolean := False;
      Authed    : Boolean := False;
      Helo_Used : Boolean := False;
      Reuse     : Session_Reusability := Closed;
      Endpoint  : Net.Endpoint;
      Limits    : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults;
      Mode      : PR.Parse_Mode := PR.Strict;
      Notes     : Results.Warning_List := Results.No_Warnings;
   end record;

end Smtplib.Sessions;
