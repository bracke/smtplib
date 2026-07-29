--  Smtplib.Authentication -- SASL authentication: typed mechanisms, on-demand
--  credential providers, selection policy, and the authentication engine
--  (section 17).
--
--  Three invariants shape this package:
--
--    AUTH-001  Credentials are sent only after the final security negotiation.
--              A password mechanism (PLAIN, LOGIN, SCRAM, CRAM-MD5) is refused
--              outright unless TLS is active; the engine writes nothing to the
--              wire before that check passes. Authentication proceeds only once
--              the caller presents the post-TLS state (TLS active).
--
--    AUTH-002  Secrets never enter diagnostics. A credential lives only inside a
--              limited, non-copyable Smtplib.Internal.Secrets.Secret (held
--              privately by Credentials); no error, warning, or context this
--              package produces ever carries a password or token octet.
--
--    AUTH-003  Mechanisms never touch the network. A Sasl_Mechanism is a pure
--              state machine: given the decoded server challenge it yields the
--              next client response bytes. The engine alone owns the SMTP AUTH
--              framing, the base64 wrapping, and the reply handling.
--
--  The library never localizes text and never models an operational failure as
--  an exception: authentication outcomes are structured values.
with Smtplib.Capabilities;
with Smtplib.Errors;
with Smtplib.Extensions;
with Smtplib.Limits;
with Smtplib.Network.Connections;
with Smtplib.Protocol_Replies;
with Smtplib.Results;
with Smtplib.Text;
with Smtplib.Tls;

private with Smtplib.Internal.Secrets;

package Smtplib.Authentication is

   ---------------------------------------------------------------------------
   --  Storage ceilings
   ---------------------------------------------------------------------------

   --  The most octets a raw (pre-base64) SASL message stores. Bounded by
   --  construction; base64 of this still fits a command line ceiling.
   Max_Sasl_Message : constant := 8_192;

   --  The longest stored authentication username / authorization identity.
   Max_Identity_Length : constant := 255;

   --  The longest password or bearer token a credential may carry.
   Max_Password_Length : constant := 4_096;

   ---------------------------------------------------------------------------
   --  Mechanism names and sets
   ---------------------------------------------------------------------------

   --  The SASL mechanisms this library implements. Order is not significance;
   --  strength ranking is a separate concern handled by selection.
   type Mechanism_Name is
     (Mech_Plain,
      Mech_Login,
      Mech_Scram_Sha_256,
      Mech_Scram_Sha_256_Plus,
      Mech_Xoauth2,
      Mech_Oauthbearer,
      Mech_Cram_Md5);

   --  A set of mechanisms.
   type Mechanism_Set is array (Mechanism_Name) of Boolean;

   --  Every mechanism.
   All_Mechanisms : constant Mechanism_Set := [others => True];

   --  The password mechanisms: those that transmit or prove a reusable secret
   --  and are therefore refused without TLS (invariant AUTH-001).
   Password_Mechanisms : constant Mechanism_Set :=
     [Mech_Plain              => True,
      Mech_Login              => True,
      Mech_Scram_Sha_256      => True,
      Mech_Scram_Sha_256_Plus => True,
      Mech_Cram_Md5           => True,
      others                  => False];

   --  The bearer-token (OAuth) mechanisms.
   Oauth_Mechanisms : constant Mechanism_Set :=
     [Mech_Xoauth2 => True, Mech_Oauthbearer => True, others => False];

   --  The mechanisms that carry TLS channel binding.
   Channel_Binding_Mechanisms : constant Mechanism_Set :=
     [Mech_Scram_Sha_256_Plus => True, others => False];

   --  The mechanisms enabled by default: everything except the legacy, weak
   --  CRAM-MD5, which is opt-in only.
   Default_Mechanisms : constant Mechanism_Set :=
     [Mech_Cram_Md5 => False, others => True];

   --  The canonical SASL registration name of a mechanism (for example
   --  "SCRAM-SHA-256-PLUS"), as it appears on an EHLO AUTH line and on the wire.
   --  @param Mechanism The mechanism to name.
   --  @return The uppercase SASL mechanism token.
   function Mechanism_Token (Mechanism : Mechanism_Name) return String;

   --  The mechanism a SASL token names, if any is recognized.
   --  @param Token The mechanism token (ASCII, case-insensitive).
   --  @param Mechanism The recognized mechanism (valid only when found).
   --  @param Found Whether Token named a known mechanism.
   procedure Mechanism_Of
     (Token     : String;
      Mechanism : out Mechanism_Name;
      Found     : out Boolean);

   --  Whether a mechanism is a password mechanism (refused without TLS).
   function Is_Password_Mechanism (Mechanism : Mechanism_Name) return Boolean is
     (Password_Mechanisms (Mechanism));

   --  Whether a mechanism is a bearer-token (OAuth) mechanism.
   function Is_Oauth_Mechanism (Mechanism : Mechanism_Name) return Boolean is
     (Oauth_Mechanisms (Mechanism));

   ---------------------------------------------------------------------------
   --  Mechanism declarations
   ---------------------------------------------------------------------------

   --  The minimum transport security a mechanism requires.
   type Tls_Requirement is
     (No_Tls_Required,           --  (unused by any built-in; reserved)
      Tls_Required,              --  TLS must be active before the exchange.
      Tls_With_Channel_Binding); --  TLS active AND channel binding available.

   --  The published static properties of a mechanism, plus the numeric
   --  challenge/response bounds sourced from Resource_Limits.
   type Mechanism_Declaration is record
      Name                      : Mechanism_Name := Mech_Plain;
      Reuses_Secret             : Boolean := True;
      Min_Tls                   : Tls_Requirement := Tls_Required;
      Supports_Channel_Binding  : Boolean := False;
      Mutual_Auth               : Boolean := False;
      Supports_Initial_Response : Boolean := True;
      Is_Oauth                  : Boolean := False;
      Is_Legacy                 : Boolean := False;
      Max_Challenge_Count       : Smtplib.Limits.Limit_Value :=
        Smtplib.Limits.Limit_Value'Last;
      Max_Challenge_Size        : Smtplib.Limits.Limit_Value :=
        Smtplib.Limits.Limit_Value'Last;
      Max_Response_Size         : Smtplib.Limits.Limit_Value :=
        Smtplib.Limits.Limit_Value'Last;
   end record;

   --  The declaration of a mechanism, with challenge/response bounds taken from
   --  Limits.
   --  @param Mechanism The mechanism to describe.
   --  @param Limits The resource limits supplying the numeric bounds.
   --  @return The mechanism's declaration.
   function Declaration_Of
     (Mechanism : Mechanism_Name;
      Limits    : Smtplib.Limits.Resource_Limits)
      return Mechanism_Declaration;

   ---------------------------------------------------------------------------
   --  Credentials -- a non-copyable carrier for one exchange's secrets
   ---------------------------------------------------------------------------

   --  The credentials for a single authentication exchange. A LIMITED type: it
   --  is never copied, and the password and bearer token it carries live only
   --  inside wiped secret holders that have no imaging or string-extraction API
   --  (invariant AUTH-002). The engine discards a Credentials value the moment
   --  the exchange ends; credentials are not retained.
   type Credentials is limited private;

   --  Set the authentication identity (authcid / username).
   --  @param Cred The credentials to populate.
   --  @param Username The login username (UTF-8).
   procedure Set_Username (Cred : in out Credentials; Username : String)
     with Pre => Username'Length <= Max_Identity_Length;

   --  Set the authorization identity (authzid); empty means "same as authcid".
   --  @param Cred The credentials to populate.
   --  @param Authzid The authorization identity (UTF-8).
   procedure Set_Authzid (Cred : in out Credentials; Authzid : String)
     with Pre => Authzid'Length <= Max_Identity_Length;

   --  Set the reusable password. It is copied into a wiped secret holder; the
   --  caller should scrub its own copy afterwards.
   --  @param Cred The credentials to populate.
   --  @param Password The account password.
   procedure Set_Password (Cred : in out Credentials; Password : String)
     with Pre => Password'Length <= Max_Password_Length;

   --  Set the OAuth bearer token. It is copied into a wiped secret holder.
   --  @param Cred The credentials to populate.
   --  @param Token The bearer token (without the "Bearer " prefix).
   procedure Set_Token (Cred : in out Credentials; Token : String)
     with Pre => Token'Length <= Max_Password_Length;

   --  Wipe and reset the credentials to empty.
   --  @param Cred The credentials to clear.
   procedure Clear (Cred : in out Credentials);

   --  Whether a username has been set.
   function Has_Username (Cred : Credentials) return Boolean;

   --  The username. Only valid when Has_Username (Cred). This is NOT a secret.
   function Username (Cred : Credentials) return String
     with Pre => Has_Username (Cred);

   --  Whether an authorization identity has been set.
   function Has_Authzid (Cred : Credentials) return Boolean;

   --  The authorization identity. Only valid when Has_Authzid (Cred).
   function Authzid (Cred : Credentials) return String
     with Pre => Has_Authzid (Cred);

   --  Whether a password has been set. (There is no accessor for its value.)
   function Has_Password (Cred : Credentials) return Boolean;

   --  Whether a bearer token has been set. (There is no accessor for its value.)
   function Has_Token (Cred : Credentials) return Boolean;

   ---------------------------------------------------------------------------
   --  Credential requests and the provider interface
   ---------------------------------------------------------------------------

   --  The context a credential provider is handed on demand: which server and
   --  mechanism, whether the transport is secured and verified, whether channel
   --  binding is available, the attempt number, and the deadline / cancellation
   --  posture. Carries no secret.
   type Credential_Request is private;

   --  Build a credential request (used by the engine, and by provider tests).
   --  @param Server_Host The server identity being authenticated to.
   --  @param Mechanism The mechanism the engine intends to run.
   --  @param Tls_Active Whether the transport is encrypted.
   --  @param Verified_Identity Whether the server identity was verified.
   --  @param Channel_Binding_Available Whether TLS channel binding is available.
   --  @param Attempt The one-based attempt number.
   --  @param Deadline_Reached Whether the operation deadline has already lapsed.
   --  @param Cancelled Whether cancellation was requested.
   --  @return The request value.
   function Make_Request
     (Server_Host               : String;
      Mechanism                 : Mechanism_Name;
      Tls_Active                : Boolean;
      Verified_Identity         : Boolean := False;
      Channel_Binding_Available : Boolean := False;
      Attempt                   : Positive := 1;
      Deadline_Reached          : Boolean := False;
      Cancelled                 : Boolean := False) return Credential_Request
     with Pre => Server_Host'Length <= Max_Identity_Length;

   --  The server identity being authenticated to.
   function Server_Host (Request : Credential_Request) return String;

   --  The mechanism the engine intends to run.
   function Requested_Mechanism
     (Request : Credential_Request) return Mechanism_Name;

   --  Whether the transport is encrypted.
   function Tls_Active (Request : Credential_Request) return Boolean;

   --  Whether the server identity was verified.
   function Verified_Identity (Request : Credential_Request) return Boolean;

   --  Whether TLS channel binding is available.
   function Channel_Binding_Available
     (Request : Credential_Request) return Boolean;

   --  The one-based attempt number.
   function Attempt (Request : Credential_Request) return Positive;

   --  Whether the operation deadline has lapsed.
   function Deadline_Reached (Request : Credential_Request) return Boolean;

   --  Whether cancellation was requested.
   function Cancelled (Request : Credential_Request) return Boolean;

   --  How a provider responded to a request.
   type Provision_Status is
     (Credentials_Provided,     --  Cred is populated for the exchange.
      Credentials_Unavailable,  --  The provider has no credentials to offer.
      Credentials_Cancelled);   --  The provider declined (deadline / cancel).

   --  A source of credentials, invoked ON DEMAND by the engine for each
   --  exchange. Limited: a provider object has identity and is never copied. The
   --  engine does not retain the credentials the provider fills.
   type Credential_Provider is limited interface;

   --  Provide the credentials for one exchange. Populate Cred (through the
   --  Set_* procedures) and report Credentials_Provided, or report why not.
   --  @param Provider The provider, which may update internal state in place.
   --  @param Request The request context (server, mechanism, TLS, ...).
   --  @param Cred The credentials to populate on success.
   --  @param Status Whether credentials were provided.
   procedure Provide
     (Provider : in out Credential_Provider;
      Request  : Credential_Request;
      Cred     : in out Credentials;
      Status   : out Provision_Status) is abstract;

   ---------------------------------------------------------------------------
   --  SASL messages and the mechanism state-machine interface (AUTH-003)
   ---------------------------------------------------------------------------

   --  A bounded raw (pre-base64) SASL message: the octets a mechanism consumes
   --  from, or produces for, the server. The engine base64-wraps it on the way
   --  to the wire and unwraps challenges on the way in.
   type Sasl_Message is private;

   --  The empty SASL message.
   Empty_Message : constant Sasl_Message;

   --  How many octets the message holds.
   function Length (Msg : Sasl_Message) return Natural;

   --  Build a SASL message from octets (used by mechanisms and tests).
   --  @param Data The raw SASL octets.
   --  @return The message value.
   function To_Message (Data : Smtplib.Octet_Array) return Sasl_Message
     with Pre => Data'Length <= Max_Sasl_Message;

   --  Build a SASL message from a String, one octet per character.
   --  @param Text The raw SASL characters.
   --  @return The message value.
   function To_Message (Text : String) return Sasl_Message
     with Pre => Text'Length <= Max_Sasl_Message;

   --  The message octets. These are the on-wire SASL response bytes (which the
   --  server sees by design); they are never routed to a diagnostic.
   function To_Octets (Msg : Sasl_Message) return Smtplib.Octet_Array;

   --  The message octets as a String, one character per octet (for tests).
   function To_String (Msg : Sasl_Message) return String;

   --  What the engine should do with a mechanism step's output.
   type Step_Action is
     (Send_Response,        --  base64-encode Output and send it as a line.
      Send_Empty_Response,  --  send an empty line (SASL "" continuation).
      Cancel_Auth);         --  abort: send "*" and fail the exchange.

   --  A pure SASL mechanism state machine (invariant AUTH-003). It never reads
   --  or writes a connection; the engine feeds it decoded challenges and takes
   --  its responses. Limited: identity, never copied.
   type Sasl_Mechanism is limited interface;

   --  Produce the client's first output. When Has_Initial is True the output is
   --  the SASL initial response, sent on the AUTH command line; when False the
   --  mechanism produces nothing until the first server challenge (LOGIN).
   --  @param Mechanism The mechanism state, advanced in place.
   --  @param Cred The credentials for this exchange (read, never retained).
   --  @param Output The initial response (meaningful when Has_Initial).
   --  @param Has_Initial Whether an initial response is present.
   procedure Begin_Auth
     (Mechanism   : in out Sasl_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean) is abstract;

   --  Consume one decoded server challenge and produce the next client
   --  response. Action tells the engine how to deliver it.
   --  @param Mechanism The mechanism state, advanced in place.
   --  @param Cred The credentials for this exchange (read, never retained).
   --  @param Challenge The decoded server challenge octets.
   --  @param Output The next response (meaningful when Action is Send_Response).
   --  @param Action What the engine should do with Output.
   procedure Step
     (Mechanism : in out Sasl_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action) is abstract;

   --  Whether the mechanism authenticates the server too (mutual auth). When
   --  True the engine requires the server verification to complete before it
   --  accepts a success reply.
   function Requires_Mutual_Auth (Mechanism : Sasl_Mechanism) return Boolean
     is abstract;

   --  Whether the mechanism has verified the server (SCRAM server signature).
   --  Meaningful only for a mechanism whose Requires_Mutual_Auth is True.
   function Mutual_Auth_Verified (Mechanism : Sasl_Mechanism) return Boolean
     is abstract;

   ---------------------------------------------------------------------------
   --  Selection policy
   ---------------------------------------------------------------------------

   --  How the engine chooses a mechanism from the server's advertised set.
   type Selection_Strategy is
     (Strongest_Available,  --  Pick the strongest mutually supported mechanism.
      First_Preferred,      --  Pick the first mutually supported preference.
      Require_Specific,     --  Use exactly one named mechanism or fail.
      Oauth_Only,           --  Only bearer-token mechanisms.
      Password_Only,        --  Only password mechanisms.
      No_Authentication);   --  Do not authenticate.

   --  The most preferences a policy stores.
   Max_Preferences : constant := 7;

   subtype Preference_Count is Natural range 0 .. Max_Preferences;
   type Preference_List is array (1 .. Max_Preferences) of Mechanism_Name;

   --  A mechanism-selection policy. Beyond the strategy it carries the ordered
   --  preference list (First_Preferred), the required mechanism (Require_
   --  Specific), whether a weaker password mechanism may be chosen after a
   --  stronger one was rejected, and whether the legacy CRAM-MD5 is enabled.
   type Selection_Policy is record
      Strategy                     : Selection_Strategy := Strongest_Available;
      Required                     : Mechanism_Name := Mech_Scram_Sha_256;
      Pref_Count                   : Preference_Count := 0;
      Preferences                  : Preference_List := [others => Mech_Plain];
      Allow_Downgrade_After_Reject : Boolean := False;
      Allow_Insecure_Legacy        : Boolean := False;
   end record;

   --  The default policy: the strongest mutually supported mechanism, no
   --  downgrade after a rejection, legacy CRAM-MD5 disabled.
   Default_Policy : constant Selection_Policy := (others => <>);

   --  A policy that never authenticates.
   No_Auth_Policy : constant Selection_Policy :=
     (Strategy => No_Authentication, others => <>);

   --  Build a policy requiring exactly one mechanism.
   --  @param Mechanism The mechanism that must be used.
   --  @param Allow_Legacy Whether CRAM-MD5 is permitted when it is the choice.
   --  @return The policy.
   function Require_Mechanism
     (Mechanism    : Mechanism_Name;
      Allow_Legacy : Boolean := False) return Selection_Policy;

   --  Build a first-preferred policy from an ordered list.
   --  @param Order The ordered preferences (first is most preferred).
   --  @param Allow_Legacy Whether CRAM-MD5 is permitted.
   --  @return The policy.
   function Prefer
     (Order        : Preference_List;
      Count        : Preference_Count;
      Allow_Legacy : Boolean := False) return Selection_Policy
     with Pre => Count > 0;

   --  The outcome of selecting a mechanism.
   type Selection_Result (Selected : Boolean := False) is record
      case Selected is
         when True =>
            Mechanism : Mechanism_Name;
         when False =>
            null;
      end case;
   end record;

   --  Choose a mechanism by intersecting the policy with the server's
   --  advertised mechanisms and the transport state. Excluded names (already
   --  rejected in this session) are skipped, and -- unless the policy permits a
   --  downgrade -- a password mechanism weaker than an already-rejected password
   --  mechanism is never chosen.
   --  @param Policy The selection policy.
   --  @param Server The server's post-TLS capability snapshot.
   --  @param Tls_Active Whether the transport is encrypted.
   --  @param Channel_Binding_Available Whether channel binding is available.
   --  @param Excluded Mechanisms already rejected this session.
   --  @return The chosen mechanism, or "none selectable".
   function Select_Mechanism
     (Policy                    : Selection_Policy;
      Server                    : Smtplib.Capabilities.Capability_Set;
      Tls_Active                : Boolean;
      Channel_Binding_Available : Boolean := False;
      Excluded                  : Mechanism_Set := [others => False])
      return Selection_Result;

   --  The strength rank of a mechanism (higher is stronger). Used by the
   --  Strongest_Available strategy and the no-downgrade rule.
   --  @param Mechanism The mechanism to rank.
   --  @return The strength rank.
   function Strength (Mechanism : Mechanism_Name) return Natural;

   ---------------------------------------------------------------------------
   --  The authentication engine
   ---------------------------------------------------------------------------

   --  How an authentication attempt turned out.
   type Auth_Outcome is
     (Authenticated,             --  The server accepted (235).
      No_Authentication,         --  The policy chose not to authenticate.
      No_Mechanism_Available,    --  No mutually supported mechanism (error).
      Tls_Required,              --  Refused: password mech without TLS (AUTH-001).
      Credentials_Unavailable,   --  The provider offered no credentials (error).
      Rejected,                  --  The server rejected, or mutual auth failed.
      Protocol_Failure);         --  Malformed exchange or a transport failure.

   --  The immutable result of an authentication attempt. On success it names
   --  the mechanism used; on any failure it carries a structured error that is
   --  guaranteed free of secret octets (invariant AUTH-002).
   type Auth_Result is private;

   --  Whether authentication succeeded.
   function Is_Authenticated (Result : Auth_Result) return Boolean;

   --  The attempt's outcome.
   function Outcome (Result : Auth_Result) return Auth_Outcome;

   --  The mechanism that was run. Only valid when a mechanism was chosen (every
   --  outcome except No_Authentication and No_Mechanism_Available).
   function Mechanism_Used (Result : Auth_Result) return Mechanism_Name
     with Pre => Outcome (Result) not in No_Authentication
                                         | No_Mechanism_Available;

   --  Whether the session may still be used after the attempt. A protocol
   --  failure desynchronizes the session and marks it not reusable.
   function Session_Reusable (Result : Auth_Result) return Boolean;

   --  The structured failure. Only valid on a non-success outcome that carries
   --  one (every outcome except Authenticated and No_Authentication).
   function Error (Result : Auth_Result) return Smtplib.Errors.Error
     with Pre => Outcome (Result) not in Authenticated | No_Authentication;

   --  The warnings gathered during the attempt.
   function Warnings (Result : Auth_Result) return Smtplib.Results.Warning_List;

   --  Authenticate over an active, post-TLS SMTP session.
   --
   --  The engine selects a mechanism (Policy intersected with Server and the
   --  transport state), enforces AUTH-001 (a password mechanism is refused with
   --  no wire write unless Tls_Active), obtains credentials from Provider on
   --  demand, then owns the whole AUTH exchange: it sends "AUTH mech
   --  [initial-response]", reads each 334 challenge, base64-decodes it, feeds
   --  the mechanism, base64-encodes the response, sends it, and resolves the
   --  final 235 / 5xx reply. A mutual-auth mechanism must verify the server
   --  before a 235 is accepted. Credentials are discarded when the exchange
   --  ends. No secret ever reaches the returned error (AUTH-002).
   --  @param Conn The live post-TLS connection (owned by the caller).
   --  @param Provider The on-demand credential source.
   --  @param Server The post-TLS capability snapshot.
   --  @param Policy The mechanism-selection policy.
   --  @param Server_Host The server identity (for the request and OAUTHBEARER).
   --  @param Tls_Active Whether the transport is encrypted (post-TLS state).
   --  @param Random A random source for mechanism nonces (SCRAM).
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Tls_Meta The completed handshake metadata (for channel binding).
   --  @param Verified_Identity Whether the server identity was verified.
   --  @param Mode The multiline strictness mode for parsing replies.
   --  @param Attempt The one-based attempt number.
   --  @param Excluded Mechanisms already rejected in this session.
   --  @param Result The immutable outcome.
   procedure Authenticate
     (Conn              : in out Network.Connections.Connection'Class;
      Provider          : in out Credential_Provider'Class;
      Server            : Smtplib.Capabilities.Capability_Set;
      Policy            : Selection_Policy;
      Server_Host       : String;
      Tls_Active        : Boolean;
      Random            : in out Smtplib.Extensions.Random_Source'Class;
      Context           : Network.Connections.Operation_Context;
      Tls_Meta          : Smtplib.Tls.Tls_Metadata := Smtplib.Tls.No_Metadata;
      Verified_Identity : Boolean := False;
      Mode              : Smtplib.Protocol_Replies.Parse_Mode :=
        Smtplib.Protocol_Replies.Strict;
      Attempt           : Positive := 1;
      Excluded          : Mechanism_Set := [others => False];
      Result            : out Auth_Result)
     with Pre => Server_Host'Length <= Max_Identity_Length;

   --  Build a structured authentication-domain error. Shared by the engine and
   --  the mechanisms; guaranteed to carry no secret.
   --  @param Kind The stable error classification.
   --  @param Message_Key The locale-neutral dotted key.
   --  @param Context Optional non-secret context.
   --  @return The structured error.
   function Auth_Error
     (Kind        : Smtplib.Errors.Error_Kind;
      Message_Key : String;
      Context     : String := "") return Smtplib.Errors.Error;

private

   package Id_Text is new Smtplib.Text.Bounded (Max_Identity_Length);

   ---------------------------------------------------------------------------
   --  Credentials
   ---------------------------------------------------------------------------

   type Credentials is limited record
      User_Set   : Boolean := False;
      User       : Id_Text.Bounded_String := Id_Text.Empty;
      Authz_Set  : Boolean := False;
      Authz      : Id_Text.Bounded_String := Id_Text.Empty;
      Pass_Set   : Boolean := False;
      Pass       : Smtplib.Internal.Secrets.Secret;
      Token_Set  : Boolean := False;
      Token      : Smtplib.Internal.Secrets.Secret;
   end record;

   --  Internal secret readers, visible to the mechanism children only. They
   --  copy the secret octets into a caller working buffer that the caller MUST
   --  scrub; there is no path that yields a secret as a String.
   function Password_Length (Cred : Credentials) return Natural;
   procedure Read_Password
     (Cred : Credentials; Into : out Smtplib.Octet_Array; Last : out Natural)
     with Pre => Into'Length >= Password_Length (Cred);
   function Token_Length (Cred : Credentials) return Natural;
   procedure Read_Token
     (Cred : Credentials; Into : out Smtplib.Octet_Array; Last : out Natural)
     with Pre => Into'Length >= Token_Length (Cred);

   function Has_Username (Cred : Credentials) return Boolean is (Cred.User_Set);
   function Has_Authzid (Cred : Credentials) return Boolean is (Cred.Authz_Set);
   function Has_Password (Cred : Credentials) return Boolean is (Cred.Pass_Set);
   function Has_Token (Cred : Credentials) return Boolean is (Cred.Token_Set);
   function Username (Cred : Credentials) return String is
     (Id_Text.To_String (Cred.User));
   function Authzid (Cred : Credentials) return String is
     (Id_Text.To_String (Cred.Authz));

   ---------------------------------------------------------------------------
   --  Credential request
   ---------------------------------------------------------------------------

   type Credential_Request is record
      Host       : Id_Text.Bounded_String := Id_Text.Empty;
      Mech       : Mechanism_Name := Mech_Plain;
      Secured    : Boolean := False;
      Verified   : Boolean := False;
      Cb_Avail   : Boolean := False;
      Att        : Positive := 1;
      Past_Due   : Boolean := False;
      Was_Cancel : Boolean := False;
   end record;

   function Server_Host (Request : Credential_Request) return String is
     (Id_Text.To_String (Request.Host));
   function Requested_Mechanism
     (Request : Credential_Request) return Mechanism_Name is (Request.Mech);
   function Tls_Active (Request : Credential_Request) return Boolean is
     (Request.Secured);
   function Verified_Identity (Request : Credential_Request) return Boolean is
     (Request.Verified);
   function Channel_Binding_Available
     (Request : Credential_Request) return Boolean is (Request.Cb_Avail);
   function Attempt (Request : Credential_Request) return Positive is
     (Request.Att);
   function Deadline_Reached (Request : Credential_Request) return Boolean is
     (Request.Past_Due);
   function Cancelled (Request : Credential_Request) return Boolean is
     (Request.Was_Cancel);

   ---------------------------------------------------------------------------
   --  SASL message
   ---------------------------------------------------------------------------

   subtype Sasl_Index is Natural range 0 .. Max_Sasl_Message;

   type Sasl_Message is record
      Len  : Sasl_Index := 0;
      Data : Smtplib.Octet_Array (1 .. Max_Sasl_Message) := [others => 0];
   end record;

   Empty_Message : constant Sasl_Message := (Len => 0, Data => [others => 0]);

   function Length (Msg : Sasl_Message) return Natural is (Msg.Len);
   function To_Octets (Msg : Sasl_Message) return Smtplib.Octet_Array is
     (Msg.Data (1 .. Msg.Len));

   ---------------------------------------------------------------------------
   --  Auth result
   ---------------------------------------------------------------------------

   type Auth_Result is record
      The_Outcome : Auth_Outcome := Protocol_Failure;
      Mech        : Mechanism_Name := Mech_Plain;
      Mech_Chosen : Boolean := False;
      Reusable    : Boolean := True;
      Err         : Smtplib.Errors.Error;
      Notes       : Smtplib.Results.Warning_List :=
        Smtplib.Results.No_Warnings;
   end record;

   function Is_Authenticated (Result : Auth_Result) return Boolean is
     (Result.The_Outcome = Authenticated);
   function Outcome (Result : Auth_Result) return Auth_Outcome is
     (Result.The_Outcome);
   function Mechanism_Used (Result : Auth_Result) return Mechanism_Name is
     (Result.Mech);
   function Session_Reusable (Result : Auth_Result) return Boolean is
     (Result.Reusable);
   function Error (Result : Auth_Result) return Smtplib.Errors.Error is
     (Result.Err);
   function Warnings
     (Result : Auth_Result) return Smtplib.Results.Warning_List is
     (Result.Notes);

end Smtplib.Authentication;
