--  Smtplib.Tls -- backend-neutral TLS settings, handshake metadata, and the
--  backend seam (section 15).
--
--  This package carries the transport-security value types and the interface a
--  concrete TLS backend implements, and NOTHING of a concrete TLS library: there
--  is no OpenSSL, GnuTLS, or any native handshake type anywhere in it. The
--  default backend is deferred to a later phase; here the seam exists so the
--  STARTTLS orchestration (child Smtplib.Tls.Starttls) and the whole session
--  layer can be written and tested against a scripted test double with no real
--  cryptography.
--
--  Two rules are embodied as types rather than prose. Verification is on by
--  default and the safe constructor Make_Settings offers no way to turn it off
--  (invariant TLS-001): disabling peer or hostname verification is possible only
--  through the child Smtplib.Tls.Unsafe, whose constructor records the
--  Tls_Without_Verification unsafe choice in the settings so the decision stays
--  traceable end to end. And backend honesty is mandatory: a backend that cannot
--  enforce a requested security property (verification, minimum version, channel
--  binding) must fail the handshake with Handshake_Unsupported rather than
--  silently proceed unverified -- the seam's contract says so, and the
--  orchestration treats every non-Handshake_Ok status as a fail-closed error.
with Smtplib.Errors;
with Smtplib.Network;
with Smtplib.Network.Connections;
with Smtplib.Text;
with Smtplib.Unsafe;

package Smtplib.Tls is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Storage ceilings
   ---------------------------------------------------------------------------

   --  Longest stored SNI server name, in characters.
   Max_Sni_Length : constant := 255;

   --  Longest stored trust-source path (file or directory), in characters.
   Max_Trust_Path_Length : constant := 1_024;

   --  Longest stored opaque client-certificate reference, in characters.
   Max_Client_Cert_Length : constant := 1_024;

   --  Longest stored certificate summary field (subject, issuer, validity), in
   --  characters.
   Max_Cert_Field_Length : constant := 512;

   --  Longest stored cipher-suite name, in characters.
   Max_Cipher_Length : constant := 128;

   --  Longest stored certificate fingerprint text, in characters.
   Max_Fingerprint_Length : constant := 128;

   --  The most channel-binding octets metadata retains (a tls-server-end-point
   --  certificate hash or a tls-exporter value; both fit comfortably here).
   Max_Channel_Binding : constant := 128;

   ---------------------------------------------------------------------------
   --  Settings enumerations
   ---------------------------------------------------------------------------

   --  The minimum TLS protocol version a handshake may negotiate. TLS 1.2 is
   --  the secure default; TLS 1.3 is selectable where the backend supports it.
   type Tls_Version is (Tls_1_2, Tls_1_3);

   --  Where the trust anchors for peer verification come from.
   type Trust_Source is
     (System_Trust,   --  The platform's system trust store (the default).
      Custom_File,    --  A single PEM/DER bundle file at Trust_Path.
      Custom_Dir,     --  A directory of trust anchors at Trust_Path.
      Memory_Store);  --  An in-memory trust store the backend was seeded with.

   --  How the TLS session is torn down. Every policy is bounded: none waits for
   --  the peer without a deadline.
   type Shutdown_Policy is
     (No_Close_Notify,        --  Close the transport without a close_notify.
      Send_Close_Notify,      --  Send close_notify, do not await the peer's.
      Bidirectional_Bounded); --  Send and await close_notify, bounded by the
                              --  operation deadline.

   --  How STARTTLS is applied on a session that begins in cleartext.
   type Starttls_Policy is
     (Disabled,       --  Never attempt STARTTLS.
      Opportunistic,  --  Upgrade when advertised; stay plaintext otherwise.
      Required);      --  Upgrade is mandatory; fail if not advertised or
                     --  refused. Use this for authenticated submission.

   ---------------------------------------------------------------------------
   --  Tls_Settings -- an immutable, validated TLS configuration
   ---------------------------------------------------------------------------

   --  An immutable TLS configuration. Built once through a constructor and read
   --  through the accessors; never mutated in place.
   type Tls_Settings is private;

   --  Build a TLS configuration with the secure defaults. Peer verification and
   --  hostname verification are always on for a value built here (invariant
   --  TLS-001): there is no parameter to disable them, so the ordinary path is
   --  verified by construction. Disabling verification is possible only through
   --  Smtplib.Tls.Unsafe, which records the choice traceably.
   --  @param Security The transport mode: Implicit_Tls (TLS from the first byte)
   --     or Starttls (begin cleartext, upgrade in-band).
   --  @param Min_Version The lowest acceptable negotiated version.
   --  @param Sni_Server_Name The SNI name to present; empty means "derive from
   --     the endpoint host".
   --  @param Trust Where trust anchors come from.
   --  @param Trust_Path The file or directory path for Custom_File / Custom_Dir;
   --     must be empty for System_Trust and Memory_Store.
   --  @param Client_Cert An opaque reference to a client certificate/key the
   --     backend resolves; empty means no client certificate.
   --  @param Shutdown The bounded shutdown policy.
   --  @return The validated settings value.
   function Make_Settings
     (Security        : Network.Connection_Security := Network.Starttls;
      Min_Version     : Tls_Version := Tls_1_2;
      Sni_Server_Name : String := "";
      Trust           : Trust_Source := System_Trust;
      Trust_Path      : String := "";
      Client_Cert     : String := "";
      Shutdown        : Shutdown_Policy := Bidirectional_Bounded)
      return Tls_Settings
     with Pre =>
       Security in Network.Starttls | Network.Implicit_Tls
       and then Sni_Server_Name'Length <= Max_Sni_Length
       and then Trust_Path'Length <= Max_Trust_Path_Length
       and then Client_Cert'Length <= Max_Client_Cert_Length
       and then (if Trust in Custom_File | Custom_Dir
                 then Trust_Path'Length > 0 else Trust_Path'Length = 0);

   --  The transport security mode (Starttls or Implicit_Tls).
   function Security_Mode (S : Tls_Settings) return Network.Connection_Security;

   --  The minimum acceptable negotiated version.
   function Min_Version (S : Tls_Settings) return Tls_Version;

   --  Whether peer-certificate verification is enabled (true unless built by
   --  the unsafe constructor).
   function Verifies_Peer (S : Tls_Settings) return Boolean;

   --  Whether hostname verification is enabled (true unless built by the unsafe
   --  constructor).
   function Verifies_Hostname (S : Tls_Settings) return Boolean;

   --  Whether an explicit SNI server name was configured.
   function Has_Sni (S : Tls_Settings) return Boolean;

   --  The configured SNI server name. Only valid when Has_Sni (S).
   function Sni_Server_Name (S : Tls_Settings) return String
     with Pre => Has_Sni (S);

   --  Where trust anchors come from.
   function Trust (S : Tls_Settings) return Trust_Source;

   --  The trust-source path. Empty for System_Trust and Memory_Store.
   function Trust_Path (S : Tls_Settings) return String;

   --  Whether a client certificate reference was configured.
   function Has_Client_Cert (S : Tls_Settings) return Boolean;

   --  The opaque client certificate reference. Only valid when
   --  Has_Client_Cert (S).
   function Client_Cert (S : Tls_Settings) return String
     with Pre => Has_Client_Cert (S);

   --  The bounded shutdown policy.
   function Shutdown (S : Tls_Settings) return Shutdown_Policy;

   --  The set of unsafe choices recorded in these settings (empty for a value
   --  built by Make_Settings; carries Tls_Without_Verification when built by the
   --  unsafe constructor).
   function Unsafe_Choices (S : Tls_Settings) return Smtplib.Unsafe.Unsafe_Choice_Set;

   ---------------------------------------------------------------------------
   --  Tls_Metadata -- the outcome of a completed handshake
   ---------------------------------------------------------------------------

   --  How peer verification turned out.
   type Verification_Result is
     (Verification_Not_Performed,  --  Verification was disabled (unsafe path).
      Verification_Succeeded,      --  The peer chain and hostname verified.
      Verification_Failed);        --  Verification was required and failed.

   --  The kind of channel-binding data captured, if any (RFC 5929 / RFC 9266).
   type Channel_Binding_Kind is
     (No_Channel_Binding,
      Tls_Server_End_Point,  --  A hash of the server certificate.
      Tls_Exporter);         --  A TLS exporter value (tls-exporter).

   --  Immutable metadata describing a completed TLS handshake. It never carries
   --  a backend-native certificate object -- only a locale-neutral summary
   --  (subject, issuer, validity window, fingerprint), the negotiated
   --  parameters, the verification outcome, resumption information, and any
   --  channel-binding octets.
   type Tls_Metadata is private;

   --  The empty metadata: no handshake has completed. A sensible starting value.
   No_Metadata : constant Tls_Metadata;

   --  Build handshake metadata. Real channel-binding octets require a concrete
   --  backend (a later phase); the test double supplies scripted values here.
   --  @param Negotiated_Version The version actually negotiated.
   --  @param Cipher The negotiated cipher-suite name.
   --  @param Subject The peer certificate subject summary.
   --  @param Issuer The peer certificate issuer summary.
   --  @param Valid_From The certificate not-before, as locale-neutral text.
   --  @param Valid_To The certificate not-after, as locale-neutral text.
   --  @param Fingerprint The certificate fingerprint text.
   --  @param Verification The verification outcome.
   --  @param Resumed Whether the session was resumed rather than fully
   --     negotiated.
   --  @param Binding_Kind The kind of channel-binding data supplied.
   --  @param Binding_Data The channel-binding octets (empty when none); octets
   --     beyond Max_Channel_Binding are dropped.
   --  @return The metadata value.
   function Make_Metadata
     (Negotiated_Version : Tls_Version;
      Cipher             : String := "";
      Subject            : String := "";
      Issuer             : String := "";
      Valid_From         : String := "";
      Valid_To           : String := "";
      Fingerprint        : String := "";
      Verification       : Verification_Result := Verification_Succeeded;
      Resumed            : Boolean := False;
      Binding_Kind       : Channel_Binding_Kind := No_Channel_Binding;
      Binding_Data       : Octet_Array := [1 .. 0 => 0]) return Tls_Metadata
     with Pre =>
       Cipher'Length <= Max_Cipher_Length
       and then Subject'Length <= Max_Cert_Field_Length
       and then Issuer'Length <= Max_Cert_Field_Length
       and then Valid_From'Length <= Max_Cert_Field_Length
       and then Valid_To'Length <= Max_Cert_Field_Length
       and then Fingerprint'Length <= Max_Fingerprint_Length;

   --  The negotiated protocol version.
   function Negotiated_Version (M : Tls_Metadata) return Tls_Version;

   --  The negotiated cipher-suite name.
   function Cipher (M : Tls_Metadata) return String;

   --  The peer certificate subject summary.
   function Subject (M : Tls_Metadata) return String;

   --  The peer certificate issuer summary.
   function Issuer (M : Tls_Metadata) return String;

   --  The certificate not-before, as text.
   function Valid_From (M : Tls_Metadata) return String;

   --  The certificate not-after, as text.
   function Valid_To (M : Tls_Metadata) return String;

   --  The certificate fingerprint text.
   function Fingerprint (M : Tls_Metadata) return String;

   --  The verification outcome.
   function Verification (M : Tls_Metadata) return Verification_Result;

   --  Whether the session was resumed.
   function Was_Resumed (M : Tls_Metadata) return Boolean;

   --  The kind of channel-binding data captured.
   function Binding_Kind (M : Tls_Metadata) return Channel_Binding_Kind;

   --  How many channel-binding octets are available.
   function Binding_Length (M : Tls_Metadata) return Natural;

   --  The channel-binding octets (empty when none was captured).
   function Binding_Data (M : Tls_Metadata) return Octet_Array;

   ---------------------------------------------------------------------------
   --  The backend seam
   ---------------------------------------------------------------------------

   --  The outcome of a handshake attempt. Only Handshake_Ok means an encrypting
   --  connection was produced.
   type Handshake_Status is
     (Handshake_Ok,                   --  Success: an encrypting connection ready.
      Handshake_Verification_Failed,  --  The peer failed verification.
      Handshake_Unsupported,          --  A requested property is unenforceable.
      Handshake_No_Backend,           --  No concrete TLS backend is available in
                                      --  this build; the default placeholder
                                      --  backend fails closed with this status.
      Handshake_Failed);              --  The handshake failed otherwise.

   --  A backend that turns a plaintext connection into an encrypting one. This
   --  is the seam a concrete TLS library implements in a later phase; the tests
   --  drive a scripted double. It is a limited interface: a backend object has
   --  identity and is never copied.
   type Tls_Backend is limited interface;

   --  Perform a TLS handshake over an existing plaintext connection and, on
   --  success, hand back a NEW connection that encrypts every subsequent octet.
   --
   --  Backend honesty is mandatory. If any requested security property in
   --  Settings cannot be enforced -- peer or hostname verification, the minimum
   --  version, requested channel binding -- the implementation MUST report a
   --  non-Handshake_Ok status and leave Secured null, never proceed unverified.
   --  On Handshake_Ok, Secured references the encrypting connection and
   --  ownership of it passes to the caller; on any other status Secured is null
   --  and the plaintext connection is left for the caller to close.
   --  @param Backend The backend, which may update internal state in place.
   --  @param Plaintext The live plaintext connection to secure.
   --  @param Settings The TLS configuration to enforce.
   --  @param Hostname The reference identity to verify the certificate against.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Secured The encrypting connection on success, otherwise null.
   --  @param Metadata The handshake metadata (populated on success).
   --  @param Status The handshake outcome.
   procedure Establish
     (Backend   : in out Tls_Backend;
      Plaintext : Network.Connections.Connection_Reference;
      Settings  : Tls_Settings;
      Hostname  : String;
      Context   : Network.Connections.Operation_Context;
      Secured   : out Network.Connections.Connection_Reference;
      Metadata  : out Tls_Metadata;
      Status    : out Handshake_Status) is abstract;

   ---------------------------------------------------------------------------
   --  Error construction (shared by the orchestration and backends)
   ---------------------------------------------------------------------------

   --  Build a structured TLS-domain error with the given kind and message key.
   --  Convenience so the orchestration and backends classify failures uniformly.
   --  @param Kind The stable error classification.
   --  @param Message_Key The locale-neutral dotted key.
   --  @param Context Optional extra context.
   --  @return The structured error.
   function Tls_Error
     (Kind        : Errors.Error_Kind;
      Message_Key : String;
      Context     : String := "") return Errors.Error;

private

   package Sni_Text is new Smtplib.Text.Bounded (Max_Sni_Length);
   package Path_Text is new Smtplib.Text.Bounded (Max_Trust_Path_Length);
   package Cert_Ref_Text is new Smtplib.Text.Bounded (Max_Client_Cert_Length);
   package Field_Text is new Smtplib.Text.Bounded (Max_Cert_Field_Length);
   package Cipher_Text is new Smtplib.Text.Bounded (Max_Cipher_Length);
   package Fp_Text is new Smtplib.Text.Bounded (Max_Fingerprint_Length);

   type Tls_Settings is record
      Security      : Network.Connection_Security := Network.Starttls;
      Min_Version   : Tls_Version := Tls_1_2;
      Verify_Peer   : Boolean := True;
      Verify_Host   : Boolean := True;
      Sni           : Sni_Text.Bounded_String := Sni_Text.Empty;
      Trust_Kind    : Trust_Source := System_Trust;
      Path          : Path_Text.Bounded_String := Path_Text.Empty;
      Cert          : Cert_Ref_Text.Bounded_String := Cert_Ref_Text.Empty;
      Shutdown_Pol  : Shutdown_Policy := Bidirectional_Bounded;
      Unsafe_Set    : Smtplib.Unsafe.Unsafe_Choice_Set :=
        Smtplib.Unsafe.No_Unsafe_Choices;
   end record;

   subtype Binding_Index is Natural range 0 .. Max_Channel_Binding;

   type Tls_Metadata is record
      Version      : Tls_Version := Tls_1_2;
      Ciph         : Cipher_Text.Bounded_String := Cipher_Text.Empty;
      Subj         : Field_Text.Bounded_String := Field_Text.Empty;
      Iss          : Field_Text.Bounded_String := Field_Text.Empty;
      From_Text    : Field_Text.Bounded_String := Field_Text.Empty;
      To_Text      : Field_Text.Bounded_String := Field_Text.Empty;
      Fp           : Fp_Text.Bounded_String := Fp_Text.Empty;
      Verify       : Verification_Result := Verification_Not_Performed;
      Resumed      : Boolean := False;
      Bind_Kind    : Channel_Binding_Kind := No_Channel_Binding;
      Bind_Len     : Binding_Index := 0;
      Bind         : Octet_Array (1 .. Max_Channel_Binding) := [others => 0];
   end record;

   No_Metadata : constant Tls_Metadata := (others => <>);

   function Security_Mode (S : Tls_Settings) return Network.Connection_Security
     is (S.Security);
   function Min_Version (S : Tls_Settings) return Tls_Version is (S.Min_Version);
   function Verifies_Peer (S : Tls_Settings) return Boolean is (S.Verify_Peer);
   function Verifies_Hostname (S : Tls_Settings) return Boolean is
     (S.Verify_Host);
   function Has_Sni (S : Tls_Settings) return Boolean is
     (not Sni_Text.Is_Empty (S.Sni));
   function Sni_Server_Name (S : Tls_Settings) return String is
     (Sni_Text.To_String (S.Sni));
   function Trust (S : Tls_Settings) return Trust_Source is (S.Trust_Kind);
   function Trust_Path (S : Tls_Settings) return String is
     (Path_Text.To_String (S.Path));
   function Has_Client_Cert (S : Tls_Settings) return Boolean is
     (not Cert_Ref_Text.Is_Empty (S.Cert));
   function Client_Cert (S : Tls_Settings) return String is
     (Cert_Ref_Text.To_String (S.Cert));
   function Shutdown (S : Tls_Settings) return Shutdown_Policy is
     (S.Shutdown_Pol);
   function Unsafe_Choices
     (S : Tls_Settings) return Smtplib.Unsafe.Unsafe_Choice_Set is (S.Unsafe_Set);

   function Negotiated_Version (M : Tls_Metadata) return Tls_Version is
     (M.Version);
   function Cipher (M : Tls_Metadata) return String is
     (Cipher_Text.To_String (M.Ciph));
   function Subject (M : Tls_Metadata) return String is
     (Field_Text.To_String (M.Subj));
   function Issuer (M : Tls_Metadata) return String is
     (Field_Text.To_String (M.Iss));
   function Valid_From (M : Tls_Metadata) return String is
     (Field_Text.To_String (M.From_Text));
   function Valid_To (M : Tls_Metadata) return String is
     (Field_Text.To_String (M.To_Text));
   function Fingerprint (M : Tls_Metadata) return String is
     (Fp_Text.To_String (M.Fp));
   function Verification (M : Tls_Metadata) return Verification_Result is
     (M.Verify);
   function Was_Resumed (M : Tls_Metadata) return Boolean is (M.Resumed);
   function Binding_Kind (M : Tls_Metadata) return Channel_Binding_Kind is
     (M.Bind_Kind);
   function Binding_Length (M : Tls_Metadata) return Natural is (M.Bind_Len);
   function Binding_Data (M : Tls_Metadata) return Octet_Array is
     (M.Bind (1 .. M.Bind_Len));

end Smtplib.Tls;
