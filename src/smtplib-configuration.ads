--  Smtplib.Configuration -- the one canonical immutable client configuration,
--  its validated builder, the secure convenience constructors, the retry policy,
--  and the runtime/backend bundle (sections 4, 42, 43).
--
--  A Client_Configuration is an immutable value composing everything a
--  submission needs: the destination endpoint, the TLS settings and STARTTLS
--  policy, the proxy settings, the authentication posture, the protocol policy
--  (SMTPUTF8 / pipelining / chunking / BDAT / HELO fallback), the phase timeouts,
--  the resource limits, the transaction policy (recipient policy, DSN), the retry
--  policy, the diagnostics privacy mode, the session-reuse policy, an optional
--  pool config, an optional spool policy, and the runtime/backends bundle
--  (network + TLS + random backends and their declared capabilities).
--
--  It is built through a mutable Configuration_Builder and FINALIZED. Finalize
--  performs NO network activity (section 42): it validates local syntax, checks
--  that configured trust and client-certificate file paths exist, checks that the
--  backend capabilities actually satisfy the requested security (backend
--  honesty), and rejects the policy contradictions of section 42 -- each as a
--  distinct structured fault. Unsafe choices recorded anywhere in the composed
--  settings (TLS-without-verification, plaintext-auth permission, proxy
--  Basic-over-cleartext, trusted-raw-message, duplicate-risk retry) are harvested
--  into the configuration and surfaced as warnings, so a successful build never
--  erases the evidence that unsafe policy is in effect (section 4).
--
--  The secure convenience constructors (Starttls_Submission,
--  Implicit_Tls_Submission, Unauthenticated_Relay) return a builder pre-loaded
--  with the section-4 secure defaults; the caller attaches the runtime and
--  finalizes. Unauthenticated_Relay additionally REQUIRES an explicit policy
--  acknowledgement, so relaying without authentication can never be selected by
--  accident.
with Smtplib.Authentication;
with Smtplib.Backends;
with Smtplib.Errors;
with Smtplib.Extensions;
with Smtplib.Limits;
with Smtplib.Network;
with Smtplib.Network.Connectors;
with Smtplib.Network.Resolution;
with Smtplib.Proxies;
with Smtplib.Results;
with Smtplib.Serialization;
with Smtplib.Sessions;
with Smtplib.Spooling;
with Smtplib.Tls;
with Smtplib.Transactions;
with Smtplib.Unsafe;

package Smtplib.Configuration is

   package Net renames Smtplib.Network;
   package Auth renames Smtplib.Authentication;

   ---------------------------------------------------------------------------
   --  Protocol policy (section 4, 42)
   ---------------------------------------------------------------------------

   --  How SMTPUTF8 is applied. Auto (the default) announces it only when the
   --  message requires it; Required forces it; Disabled forbids it.
   type Smtputf8_Mode is (Utf8_Auto, Utf8_Required, Utf8_Disabled);

   --  How CHUNKING / BDAT is applied. Auto selects BDAT when appropriate;
   --  Disabled forbids it.
   type Chunking_Mode is (Chunk_Auto, Chunk_Disabled);

   --  How PIPELINING is applied. Auto pipelines only when advertised; Disabled
   --  never pipelines.
   type Pipelining_Mode is (Pipe_Auto, Pipe_Disabled);

   --  The protocol policy: the section-4 protocol defaults plus the knobs the
   --  configuration contradiction checks consult.
   type Protocol_Policy is record
      Smtputf8           : Smtputf8_Mode   := Utf8_Auto;
      Chunking           : Chunking_Mode   := Chunk_Auto;
      Pipelining         : Pipelining_Mode := Pipe_Auto;
      Require_Bdat       : Boolean := False;  --  demand BDAT framing
      Require_Binarymime : Boolean := False;  --  demand BINARYMIME (needs BDAT)
      Allow_Bdat         : Boolean := True;   --  permit BDAT at all
      Ehlo_Required      : Boolean := True;   --  EHLO required (no HELO-only)
      Allow_Helo_Fallback : Boolean := False; --  disabled by default (section 4)
      Require_Exact_Size : Boolean := False;  --  demand an exact serialized size
   end record;

   --  The default protocol policy (section 4 defaults).
   Default_Protocol_Policy : constant Protocol_Policy := (others => <>);

   ---------------------------------------------------------------------------
   --  Diagnostics privacy (section 41)
   ---------------------------------------------------------------------------

   --  The diagnostics privacy mode. Metadata-minimal is the default (section 4).
   --  Secrets are never emitted under any mode.
   type Privacy_Mode is
     (Metadata_Minimal, Redacted_Addresses, Full_Except_Secrets);

   ---------------------------------------------------------------------------
   --  Session-reuse policy (section 4, 37)
   ---------------------------------------------------------------------------

   --  How sessions may be reused. Bounded reuse is the default (section 4).
   type Reuse_Policy is
     (Reuse_Disabled,        --  never reuse a session
      Bounded_Reuse,         --  DEFAULT: reuse a verified reusable session
      Single_Use_Sessions);  --  a session serves exactly one transaction

   ---------------------------------------------------------------------------
   --  Pool config (section 39; disabled unless configured)
   ---------------------------------------------------------------------------

   --  Optional connection-pool configuration. Disabled by default (section 4);
   --  bounds come from the resource limits.
   type Pool_Config is record
      Enabled : Boolean := False;
      Shared  : Boolean := True;  --  the pool is shared across tasks
   end record;

   --  Pooling disabled.
   No_Pool : constant Pool_Config := (Enabled => False, Shared => True);

   ---------------------------------------------------------------------------
   --  Retry policy (section 38) -- SAFETY-CRITICAL
   ---------------------------------------------------------------------------

   --  A bounded, caller-driven retry policy. Automatic retry happens ONLY after
   --  a definite transient non-acceptance (the retry driver in Smtplib.Submission
   --  enforces the full eligibility rule). The backoff is a bounded schedule the
   --  caller (or an async wrapper) may consult to pace attempts; this is NOT a
   --  durable long-term scheduler (explicit non-goal, section 3), and the
   --  synchronous driver does not persist or sleep on it.
   type Retry_Policy is record
      Enabled      : Boolean := True;
      --  Total attempts, including the first. One means no retry.
      Max_Attempts : Attempt_Count := 3;
      --  Backoff schedule: the delay before attempt N is Base_Delay scaled by
      --  Multiplier**(N-2), capped at Max_Delay; attempt 1 has no delay.
      Base_Delay   : Duration := 1.0;
      Max_Delay    : Duration := 30.0;
      Multiplier   : Positive := 2;
      --  Permit retrying a non-repeatable source (requires a permitted spool).
      Allow_Nonrepeatable : Boolean := False;
      --  The explicit, traceable acknowledgement that overrides the "never retry
      --  after unknown acceptance" default (section 4). Not acknowledged by
      --  default; retry-after-unknown stays refused.
      Duplicate_Risk : Smtplib.Unsafe.Duplicate_Risk_Retry :=
        Smtplib.Unsafe.No_Duplicate_Risk_Retry;
   end record;

   --  The default retry policy: up to three attempts, exponential backoff, no
   --  non-repeatable retry, no duplicate-risk override.
   Default_Retry_Policy : constant Retry_Policy := (others => <>);

   --  A policy that never retries automatically.
   No_Retry : constant Retry_Policy :=
     (Enabled      => False,
      Max_Attempts => 1,
      others       => <>);

   --  The bounded backoff delay recommended before a given attempt number
   --  (one-based). Attempt 1 is the first attempt and has no delay. The result
   --  is capped at Max_Delay. The CALLER drives the actual timing.
   --  @param Policy The retry policy.
   --  @param Attempt The one-based attempt number about to be started.
   --  @return The recommended non-negative delay before that attempt.
   function Delay_Before_Attempt
     (Policy : Retry_Policy; Attempt : Attempt_Count) return Duration;

   ---------------------------------------------------------------------------
   --  Runtime / backend bundle (section 43)
   ---------------------------------------------------------------------------

   --  The injected runtime backends a submission drives, plus the honest
   --  capability declaration checked at finalize time. All backends are held by
   --  anonymous access (they are shared, live, limited objects); a null facility
   --  is simply not exercised. Provider_Shareable states whether the credential
   --  provider is safe to share across a pool.
   type Client_Runtime is private;

   --  Assemble the runtime bundle.
   --  @param Resolver The name resolver.
   --  @param Connector The single-address connector.
   --  @param Tls_Backend The TLS backend (required for TLS).
   --  @param Provider The on-demand credential provider (required for auth).
   --  @param Random The random source (the default OS backend, or a test double).
   --  @param Capabilities The backend bundle's honest capability declaration.
   --  @param Driver The address-racing driver.
   --  @param Provider_Shareable Whether the credential provider may be shared in
   --     a pool.
   --  @param Diagnostics The diagnostic sink the submission emits to, or null.
   --  @param Progress The progress sink the submission reports to, or null.
   --  @return The runtime bundle.
   function Make_Runtime
     (Resolver          : access Net.Resolution.Resolver'Class := null;
      Connector         : access Net.Connectors.Connector'Class := null;
      Tls_Backend       : access Smtplib.Tls.Tls_Backend'Class := null;
      Provider          : access Auth.Credential_Provider'Class := null;
      Random            : access Smtplib.Extensions.Random_Source'Class := null;
      Capabilities      : Backends.Backend_Capabilities := Backends.No_Capabilities;
      Driver            : Net.Connectors.Race_Driver :=
        Net.Connectors.Sequential_Driver;
      Provider_Shareable : Boolean := True;
      Diagnostics       : access Smtplib.Extensions.Diagnostic_Sink'Class := null;
      Progress          : access Smtplib.Extensions.Progress_Sink'Class := null)
      return Client_Runtime;

   ---------------------------------------------------------------------------
   --  Unauthenticated-relay acknowledgement (section 42)
   ---------------------------------------------------------------------------

   --  An explicit acknowledgement that an unauthenticated relay is intended. The
   --  Unauthenticated_Relay convenience constructor requires it, so relaying
   --  without authentication is never selected by accident. A default value is
   --  NOT acknowledged and the constructor rejects it.
   type Relay_Acknowledgement is private;

   --  The default, un-acknowledged relay token.
   No_Relay_Acknowledgement : constant Relay_Acknowledgement;

   --  Acknowledge an intentional unauthenticated relay.
   --  @return An acknowledged relay token.
   function Acknowledge_Unauthenticated_Relay return Relay_Acknowledgement;

   --  Whether the relay token is acknowledged.
   function Is_Acknowledged (Token : Relay_Acknowledgement) return Boolean;

   ---------------------------------------------------------------------------
   --  The immutable client configuration
   ---------------------------------------------------------------------------

   --  The one canonical immutable configuration. Built only by Finalize; read
   --  through the accessors.
   type Client_Configuration is private;

   --  The destination endpoint.
   function Endpoint (Config : Client_Configuration) return Net.Endpoint;

   --  The TLS settings.
   function Tls_Settings
     (Config : Client_Configuration) return Smtplib.Tls.Tls_Settings;

   --  The STARTTLS policy.
   function Starttls_Policy
     (Config : Client_Configuration) return Smtplib.Tls.Starttls_Policy;

   --  The proxy settings.
   function Proxy
     (Config : Client_Configuration) return Smtplib.Proxies.Proxy_Settings;

   --  Whether automatic authentication is configured.
   function Auto_Authenticate (Config : Client_Configuration) return Boolean;

   --  The authentication selection policy.
   function Auth_Policy
     (Config : Client_Configuration) return Auth.Selection_Policy;

   --  The protocol policy.
   function Protocol (Config : Client_Configuration) return Protocol_Policy;

   --  The phase timeouts.
   function Timeouts
     (Config : Client_Configuration) return Sessions.Phase_Timeouts;

   --  The resource limits.
   function Limits
     (Config : Client_Configuration) return Smtplib.Limits.Resource_Limits;

   --  The transaction policy.
   function Transaction_Policy
     (Config : Client_Configuration) return Transactions.Transaction_Policy;

   --  The retry policy.
   function Retry (Config : Client_Configuration) return Retry_Policy;

   --  The diagnostics privacy mode.
   function Diagnostics_Privacy
     (Config : Client_Configuration) return Privacy_Mode;

   --  The session-reuse policy.
   function Session_Reuse (Config : Client_Configuration) return Reuse_Policy;

   --  The pool config.
   function Pool (Config : Client_Configuration) return Pool_Config;

   --  The spool policy.
   function Spool
     (Config : Client_Configuration) return Smtplib.Spooling.Spool_Policy;

   --  The serialization profile.
   function Serialization_Profile
     (Config : Client_Configuration) return Smtplib.Serialization.Serialization_Profile;

   --  The runtime bundle.
   function Runtime (Config : Client_Configuration) return Client_Runtime;

   --  The runtime's random source (null when none was attached). Exposed so the
   --  submission layer can seal a message into a spool when spooling is
   --  configured.
   function Runtime_Random
     (Config : Client_Configuration)
      return access Smtplib.Extensions.Random_Source'Class;

   --  The runtime's diagnostic sink (null when none was attached). The
   --  submission layer builds a reporter over it that redacts each event
   --  before emission (invariant DIAG-002).
   function Runtime_Diagnostics
     (Config : Client_Configuration)
      return access Smtplib.Extensions.Diagnostic_Sink'Class;

   --  The runtime's progress sink (null when none was attached).
   function Runtime_Progress
     (Config : Client_Configuration)
      return access Smtplib.Extensions.Progress_Sink'Class;

   --  The declared backend capabilities.
   function Backend_Capabilities
     (Config : Client_Configuration) return Backends.Backend_Capabilities;

   --  The set of unsafe choices in effect anywhere in the configuration
   --  (harvested from TLS, proxy, auth, and the raw-message declaration). Empty
   --  for a fully secure configuration. Traceable end to end (section 4).
   function Unsafe_Choices
     (Config : Client_Configuration) return Smtplib.Unsafe.Unsafe_Choice_Set;

   --  Whether any unsafe choice is in effect.
   function Has_Unsafe_Choices (Config : Client_Configuration) return Boolean;

   --  The warnings the configuration carries (unsafe-choice notices, DSN-omit
   --  policy, and so on).
   function Warnings
     (Config : Client_Configuration) return Results.Warning_List;

   --  Derive a session-open configuration from the client configuration.
   --  @param Config The client configuration.
   --  @return The equivalent session configuration.
   function To_Session_Config
     (Config : Client_Configuration) return Sessions.Session_Config;

   --  Derive the session backend bundle from the client configuration's runtime.
   --  @param Config The client configuration.
   --  @return The equivalent session backends.
   function To_Session_Backends
     (Config : Client_Configuration) return Sessions.Session_Backends;

   ---------------------------------------------------------------------------
   --  The mutable builder
   ---------------------------------------------------------------------------

   --  A mutable configuration builder. Setters accumulate the composed pieces;
   --  Finalize validates and freezes an immutable Client_Configuration. The
   --  builder starts from the section-4 secure defaults.
   type Configuration_Builder is private;

   --  A fresh builder carrying the section-4 secure defaults and no endpoint.
   function New_Builder return Configuration_Builder;

   --  Set the destination endpoint (required).
   procedure Set_Endpoint
     (Builder : in out Configuration_Builder; Endpoint : Net.Endpoint);

   --  Set the TLS settings, the STARTTLS policy, and whether revocation checking
   --  is required.
   procedure Set_Tls
     (Builder           : in out Configuration_Builder;
      Settings          : Smtplib.Tls.Tls_Settings;
      Starttls          : Smtplib.Tls.Starttls_Policy :=
        Smtplib.Tls.Opportunistic;
      Require_Revocation : Boolean := False);

   --  Set the proxy settings.
   procedure Set_Proxy
     (Builder : in out Configuration_Builder;
      Proxy   : Smtplib.Proxies.Proxy_Settings);

   --  Set the authentication posture. When authenticating over a plaintext
   --  transport is intended, an explicit plaintext-auth Permission is required
   --  (else Finalize reports a contradiction).
   procedure Set_Authentication
     (Builder    : in out Configuration_Builder;
      Auto       : Boolean;
      Policy     : Auth.Selection_Policy := Auth.Default_Policy;
      Permission : Smtplib.Unsafe.Plaintext_Auth_Permission :=
        Smtplib.Unsafe.No_Plaintext_Auth_Permission);

   --  Set the protocol policy.
   procedure Set_Protocol
     (Builder : in out Configuration_Builder; Policy : Protocol_Policy);

   --  Set the phase timeouts.
   procedure Set_Timeouts
     (Builder : in out Configuration_Builder;
      Timeouts : Sessions.Phase_Timeouts);

   --  Set the resource limits.
   procedure Set_Limits
     (Builder : in out Configuration_Builder;
      Limits  : Smtplib.Limits.Resource_Limits);

   --  Set the transaction policy and whether DSN is required (a required DSN with
   --  an omit-on-missing policy is a contradiction).
   procedure Set_Transaction_Policy
     (Builder     : in out Configuration_Builder;
      Policy      : Transactions.Transaction_Policy;
      Require_Dsn : Boolean := False);

   --  Set the retry policy.
   procedure Set_Retry
     (Builder : in out Configuration_Builder; Policy : Retry_Policy);

   --  Set the diagnostics privacy mode.
   procedure Set_Diagnostics
     (Builder : in out Configuration_Builder; Mode : Privacy_Mode);

   --  Set the session-reuse policy.
   procedure Set_Session_Reuse
     (Builder : in out Configuration_Builder; Policy : Reuse_Policy);

   --  Set the pool config.
   procedure Set_Pool
     (Builder : in out Configuration_Builder; Pool : Pool_Config);

   --  Set the spool policy.
   procedure Set_Spool
     (Builder : in out Configuration_Builder;
      Spool   : Smtplib.Spooling.Spool_Policy);

   --  Set the serialization profile.
   procedure Set_Serialization_Profile
     (Builder : in out Configuration_Builder;
      Profile : Smtplib.Serialization.Serialization_Profile);

   --  Set the runtime/backends bundle.
   procedure Set_Runtime
     (Builder : in out Configuration_Builder; Runtime : Client_Runtime);

   --  Declare a caller-supplied raw serialized message trusted (records the
   --  Trusted_Raw_Message unsafe choice).
   procedure Declare_Raw_Message_Trusted
     (Builder   : in out Configuration_Builder;
      Assertion : Smtplib.Unsafe.Trusted_Raw_Message_Assertion);

   ---------------------------------------------------------------------------
   --  Contradiction faults (section 42)
   ---------------------------------------------------------------------------

   --  The distinct configuration contradictions Finalize rejects (section 42).
   --  Each maps to a structured error with its own message key.
   type Config_Fault is
     (No_Fault,
      No_Endpoint,
      Starttls_Required_With_Implicit_Tls,
      Missing_Tls_For_Implicit,
      Auth_Over_Plaintext_Not_Permitted,
      Verification_Off_Without_Unsafe_Choice,
      Hostname_Verification_Without_Identity,
      Trust_Path_Not_Found,
      Revocation_Unsupported_By_Backend,
      Tls_Backend_Cannot_Verify,
      Require_Bdat_While_Chunking_Disabled,
      Binarymime_While_Bdat_Prohibited,
      Smtputf8_Required_Under_Helo_Only,
      Dsn_Required_But_Omitted,
      Retry_Limit_Above_Resource_Limit,
      Retry_Nonrepeatable_Without_Spool,
      Exact_Size_Single_Use_Without_Spool,
      Pool_Without_Reuse,
      Nonshareable_Provider_In_Shared_Pool,
      Invalid_Spool_Limits,
      Invalid_Limits);

   ---------------------------------------------------------------------------
   --  Finalization outcome
   ---------------------------------------------------------------------------

   --  The outcome of Finalize: the immutable configuration on success, or the
   --  structured contradiction on failure (with warnings either way).
   type Configuration_Result is private;

   --  Whether finalization succeeded.
   function Is_Success (Result : Configuration_Result) return Boolean;

   --  The finalized configuration. Only valid on success.
   function Value
     (Result : Configuration_Result) return Client_Configuration
     with Pre => Is_Success (Result);

   --  The structured failure. Only valid on failure.
   function Error (Result : Configuration_Result) return Errors.Error
     with Pre => not Is_Success (Result);

   --  The specific contradiction that caused the failure (No_Fault on success).
   function Fault (Result : Configuration_Result) return Config_Fault;

   --  The warnings gathered during finalization.
   function Warnings (Result : Configuration_Result) return Results.Warning_List;

   --  Validate the builder and, on success, freeze it into an immutable
   --  Client_Configuration. Performs NO network activity: it validates local
   --  syntax, checks that configured trust / client-certificate file paths
   --  exist, checks that the runtime's declared capabilities satisfy the
   --  requested security, and rejects the section-42 contradictions.
   --  @param Builder The composed builder.
   --  @return The finalization outcome.
   function Finalize (Builder : Configuration_Builder) return Configuration_Result;

   ---------------------------------------------------------------------------
   --  Secure convenience constructors (section 4, 42)
   ---------------------------------------------------------------------------

   --  A STARTTLS submission builder with the section-4 secure defaults: STARTTLS
   --  required, peer + hostname verification on, minimum TLS 1.2, system trust,
   --  no plaintext fallback, automatic authentication after the final post-TLS
   --  EHLO, HELO fallback disabled. Default port 587. Attach a runtime and
   --  finalize.
   --  @param Host The submission host.
   --  @param Ehlo The EHLO identity to announce.
   --  @param Port The submission port (default 587).
   --  @param Auth_Policy The mechanism-selection policy.
   --  @return A pre-configured builder.
   function Starttls_Submission
     (Host        : String;
      Ehlo        : String;
      Port        : Port_Number := 587;
      Auth_Policy : Auth.Selection_Policy := Auth.Default_Policy)
      return Configuration_Builder
     with Pre => Host'Length in 1 .. Net.Max_Host_Length
                 and then Ehlo'Length in 1 .. Net.Max_Ehlo_Length;

   --  An implicit-TLS (SMTPS) submission builder with the section-4 secure
   --  defaults: TLS from the first byte, peer + hostname verification on, minimum
   --  TLS 1.2, system trust, automatic authentication. Default port 465.
   --  @param Host The submission host.
   --  @param Ehlo The EHLO identity to announce.
   --  @param Port The submission port (default 465).
   --  @param Auth_Policy The mechanism-selection policy.
   --  @return A pre-configured builder.
   function Implicit_Tls_Submission
     (Host        : String;
      Ehlo        : String;
      Port        : Port_Number := 465;
      Auth_Policy : Auth.Selection_Policy := Auth.Default_Policy)
      return Configuration_Builder
     with Pre => Host'Length in 1 .. Net.Max_Host_Length
                 and then Ehlo'Length in 1 .. Net.Max_Ehlo_Length;

   --  An unauthenticated relay builder. It REQUIRES an explicit acknowledgement
   --  (the constructor rejects an unacknowledged token by raising its
   --  precondition), so relaying without authentication is never accidental.
   --  Security depends on the explicit Security mode chosen: for a plaintext
   --  relay TLS is not attempted; for a Starttls or Implicit_Tls relay the
   --  secure TLS defaults apply.
   --  @param Host The relay host.
   --  @param Ehlo The EHLO identity to announce.
   --  @param Port The relay port.
   --  @param Security The explicit connection security mode.
   --  @param Ack The required unauthenticated-relay acknowledgement.
   --  @return A pre-configured builder with authentication disabled.
   function Unauthenticated_Relay
     (Host     : String;
      Ehlo     : String;
      Port     : Port_Number;
      Security : Net.Connection_Security;
      Ack      : Relay_Acknowledgement)
      return Configuration_Builder
     with Pre => Host'Length in 1 .. Net.Max_Host_Length
                 and then Ehlo'Length in 1 .. Net.Max_Ehlo_Length
                 and then Is_Acknowledged (Ack);

private

   type Relay_Acknowledgement is record
      Acknowledged : Boolean := False;
   end record;

   No_Relay_Acknowledgement : constant Relay_Acknowledgement :=
     (Acknowledged => False);

   function Acknowledge_Unauthenticated_Relay return Relay_Acknowledgement is
     (Acknowledged => True);

   function Is_Acknowledged (Token : Relay_Acknowledgement) return Boolean is
     (Token.Acknowledged);

   type Client_Runtime is record
      Resolver          : access Net.Resolution.Resolver'Class := null;
      Connector         : access Net.Connectors.Connector'Class := null;
      Tls_Backend       : access Smtplib.Tls.Tls_Backend'Class := null;
      Provider          : access Auth.Credential_Provider'Class := null;
      Random            : access Smtplib.Extensions.Random_Source'Class := null;
      Caps              : Backends.Backend_Capabilities := Backends.No_Capabilities;
      Driver            : Net.Connectors.Race_Driver :=
        Net.Connectors.Sequential_Driver;
      Provider_Shareable : Boolean := True;
      Diagnostics       : access Smtplib.Extensions.Diagnostic_Sink'Class := null;
      Progress          : access Smtplib.Extensions.Progress_Sink'Class := null;
   end record;

   type Config_State is record
      Has_Endpoint  : Boolean := False;
      Endpoint      : Net.Endpoint;
      Tls           : Smtplib.Tls.Tls_Settings := Smtplib.Tls.Make_Settings;
      Starttls      : Smtplib.Tls.Starttls_Policy := Smtplib.Tls.Opportunistic;
      Require_Revocation : Boolean := False;
      Proxy         : Smtplib.Proxies.Proxy_Settings :=
        Smtplib.Proxies.Make_Proxy_Settings (Smtplib.Proxies.No_Proxy);
      Auto_Auth     : Boolean := False;
      Auth_Pol      : Auth.Selection_Policy := Auth.Default_Policy;
      Plain_Auth    : Smtplib.Unsafe.Plaintext_Auth_Permission :=
        Smtplib.Unsafe.No_Plaintext_Auth_Permission;
      Prot          : Protocol_Policy := Default_Protocol_Policy;
      Times         : Sessions.Phase_Timeouts := Sessions.Default_Timeouts;
      Lims          : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults;
      Txn           : Transactions.Transaction_Policy := Transactions.Default_Policy;
      Require_Dsn   : Boolean := False;
      Retry_Pol     : Retry_Policy := Default_Retry_Policy;
      Privacy       : Privacy_Mode := Metadata_Minimal;
      Reuse         : Reuse_Policy := Bounded_Reuse;
      Pool          : Pool_Config := No_Pool;
      Spool         : Smtplib.Spooling.Spool_Policy := Smtplib.Spooling.No_Spooling;
      Profile       : Smtplib.Serialization.Serialization_Profile :=
        Smtplib.Serialization.Default_Profile;
      Runtime       : Client_Runtime;
      Trusted_Raw   : Smtplib.Unsafe.Trusted_Raw_Message_Assertion :=
        Smtplib.Unsafe.No_Trusted_Raw_Message;
   end record;

   type Configuration_Builder is record
      State : Config_State;
   end record;

   type Client_Configuration is record
      State : Config_State;
      Notes : Results.Warning_List := Results.No_Warnings;
      Unsafe_Set : Smtplib.Unsafe.Unsafe_Choice_Set :=
        Smtplib.Unsafe.No_Unsafe_Choices;
   end record;

   type Configuration_Result (Ok : Boolean := False) is record
      Notes    : Results.Warning_List := Results.No_Warnings;
      The_Fault : Config_Fault := No_Fault;
      case Ok is
         when True  => The_Value : Client_Configuration;
         when False => The_Error : Errors.Error;
      end case;
   end record;

   function Is_Success (Result : Configuration_Result) return Boolean is
     (Result.Ok);
   function Fault (Result : Configuration_Result) return Config_Fault is
     (Result.The_Fault);
   function Warnings (Result : Configuration_Result) return Results.Warning_List is
     (Result.Notes);

   function Endpoint (Config : Client_Configuration) return Net.Endpoint is
     (Config.State.Endpoint);
   function Tls_Settings
     (Config : Client_Configuration) return Smtplib.Tls.Tls_Settings is
     (Config.State.Tls);
   function Starttls_Policy
     (Config : Client_Configuration) return Smtplib.Tls.Starttls_Policy is
     (Config.State.Starttls);
   function Proxy
     (Config : Client_Configuration) return Smtplib.Proxies.Proxy_Settings is
     (Config.State.Proxy);
   function Auto_Authenticate (Config : Client_Configuration) return Boolean is
     (Config.State.Auto_Auth);
   function Auth_Policy
     (Config : Client_Configuration) return Auth.Selection_Policy is
     (Config.State.Auth_Pol);
   function Protocol (Config : Client_Configuration) return Protocol_Policy is
     (Config.State.Prot);
   function Timeouts
     (Config : Client_Configuration) return Sessions.Phase_Timeouts is
     (Config.State.Times);
   function Limits
     (Config : Client_Configuration) return Smtplib.Limits.Resource_Limits is
     (Config.State.Lims);
   function Transaction_Policy
     (Config : Client_Configuration) return Transactions.Transaction_Policy is
     (Config.State.Txn);
   function Retry (Config : Client_Configuration) return Retry_Policy is
     (Config.State.Retry_Pol);
   function Diagnostics_Privacy
     (Config : Client_Configuration) return Privacy_Mode is
     (Config.State.Privacy);
   function Session_Reuse (Config : Client_Configuration) return Reuse_Policy is
     (Config.State.Reuse);
   function Pool (Config : Client_Configuration) return Pool_Config is
     (Config.State.Pool);
   function Spool
     (Config : Client_Configuration) return Smtplib.Spooling.Spool_Policy is
     (Config.State.Spool);
   function Serialization_Profile
     (Config : Client_Configuration)
      return Smtplib.Serialization.Serialization_Profile is
     (Config.State.Profile);
   function Runtime (Config : Client_Configuration) return Client_Runtime is
     (Config.State.Runtime);
   function Runtime_Random
     (Config : Client_Configuration)
      return access Smtplib.Extensions.Random_Source'Class is
     (Config.State.Runtime.Random);
   function Runtime_Diagnostics
     (Config : Client_Configuration)
      return access Smtplib.Extensions.Diagnostic_Sink'Class is
     (Config.State.Runtime.Diagnostics);
   function Runtime_Progress
     (Config : Client_Configuration)
      return access Smtplib.Extensions.Progress_Sink'Class is
     (Config.State.Runtime.Progress);
   function Backend_Capabilities
     (Config : Client_Configuration) return Backends.Backend_Capabilities is
     (Config.State.Runtime.Caps);
   function Unsafe_Choices
     (Config : Client_Configuration) return Smtplib.Unsafe.Unsafe_Choice_Set is
     (Config.Unsafe_Set);
   function Has_Unsafe_Choices (Config : Client_Configuration) return Boolean is
     (not Smtplib.Unsafe.Is_Empty (Config.Unsafe_Set));
   function Warnings
     (Config : Client_Configuration) return Results.Warning_List is
     (Config.Notes);

end Smtplib.Configuration;
