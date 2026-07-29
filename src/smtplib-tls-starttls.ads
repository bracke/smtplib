--  Smtplib.Tls.Starttls -- the STARTTLS upgrade orchestration (section 15).
--
--  This is the security-critical routine that turns a live plaintext SMTP
--  session into an encrypted one, and it is written to fail closed. It drives
--  the exchange over a Connection with a Tls_Backend'Class, the reply parser,
--  and the pre-TLS capability set, and it enforces three invariants directly:
--
--    TLS-002  After a failed STARTTLS -- a refused 220, a failed or unverified
--             handshake, or a broken post-TLS re-negotiation -- the connection
--             is closed, plaintext SMTP is never resumed, and the session is
--             marked not reusable. There is no plaintext fallback, ever.
--
--    TLS-003  After a successful STARTTLS the pre-TLS capabilities are discarded
--             (through Capabilities.After_Starttls, which bumps the generation
--             and flags the snapshot post-TLS), EHLO is re-sent on the encrypted
--             connection, the new capability set is parsed, and policy is
--             re-evaluated against it. No authentication happens before this
--             final post-TLS EHLO: the orchestration exposes "TLS active +
--             post-TLS capabilities" as the precondition state and stops there.
--
--    TLS-001  Verification is the backend's responsibility; this routine treats
--             every non-Handshake_Ok status (including Handshake_Unsupported and
--             Handshake_Verification_Failed) as a fail-closed error.
--
--  The routine performs no cryptography itself; it invokes the injected backend.
with Smtplib.Capabilities;
with Smtplib.Errors;
with Smtplib.Network;
with Smtplib.Network.Connections;
with Smtplib.Protocol_Replies;
with Smtplib.Results;

package Smtplib.Tls.Starttls is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Outcome and result
   ---------------------------------------------------------------------------

   --  The disposition of a STARTTLS attempt. Only Established means TLS is
   --  active; the two Skipped values leave a reusable plaintext session; the
   --  remaining values are fail-closed (connection closed, not reusable).
   type Starttls_Outcome is
     (Established,              --  TLS active; post-TLS capabilities are ready.
      Skipped_Not_Advertised,  --  Opportunistic and STARTTLS not advertised.
      Skipped_Disabled,        --  Disabled policy: no attempt was made.
      Required_Not_Advertised, --  Required policy but STARTTLS not advertised.
      Command_Refused,         --  The server did not answer STARTTLS with 220.
      Handshake_Error,         --  The backend handshake failed or was unverified.
      Rehello_Failed);         --  The post-TLS EHLO or its parse failed.

   --  The immutable result of Perform. On Established it carries the encrypting
   --  connection reference, the post-TLS capability snapshot, and the handshake
   --  metadata; on any fail-closed outcome it carries a structured error and
   --  reports the connection closed and the session not reusable.
   type Starttls_Result is private;

   --  Whether TLS was established (the only success outcome).
   function Is_Established (R : Starttls_Result) return Boolean;

   --  The attempt's disposition.
   function Outcome (R : Starttls_Result) return Starttls_Outcome;

   --  Whether the session may still be used after the attempt. False after any
   --  fail-closed outcome (invariant TLS-002).
   function Session_Reusable (R : Starttls_Result) return Boolean;

   --  Whether the connection was closed by the attempt (true for every
   --  fail-closed outcome, false when established or skipped).
   function Connection_Closed (R : Starttls_Result) return Boolean;

   --  The encrypting connection to use from here on. Only valid when
   --  Is_Established (R); the pre-TLS connection must not be touched again.
   function Secured (R : Starttls_Result) return Network.Connections.Connection_Reference
     with Pre => Is_Established (R);

   --  The post-TLS capability snapshot (a fresh generation, flagged post-TLS,
   --  carrying none of the pre-TLS capabilities). Only valid when established.
   function Post_Tls_Capabilities
     (R : Starttls_Result) return Smtplib.Capabilities.Capability_Set
     with Pre => Is_Established (R);

   --  The handshake metadata. Only valid when established.
   function Metadata (R : Starttls_Result) return Tls_Metadata
     with Pre => Is_Established (R);

   --  The structured failure. Only valid on a fail-closed outcome.
   function Error (R : Starttls_Result) return Smtplib.Errors.Error
     with Pre => not Is_Established (R)
                 and then Outcome (R) not in Skipped_Not_Advertised
                                             | Skipped_Disabled;

   --  Warnings gathered during the attempt (for example Session_Not_Reusable on
   --  a fail-closed outcome).
   function Warnings (R : Starttls_Result) return Smtplib.Results.Warning_List;

   ---------------------------------------------------------------------------
   --  The orchestration
   ---------------------------------------------------------------------------

   --  Drive a STARTTLS upgrade on an active plaintext session.
   --
   --  The caller has already consumed the greeting and the pre-TLS EHLO and
   --  passes the resulting Pre_Tls snapshot. Depending on Policy and whether
   --  STARTTLS is advertised, Perform either skips the upgrade (leaving a
   --  reusable plaintext session), fails closed, or: sends STARTTLS, awaits a
   --  220, invokes Backend.Establish, and on success discards the pre-TLS
   --  capabilities, re-sends EHLO on the encrypted connection, parses the new
   --  capabilities, and returns them as the post-TLS state (TLS-003). Any refused
   --  220, failed handshake, or broken re-EHLO closes the connection and marks
   --  the session not reusable with no plaintext fallback (TLS-002).
   --  @param Plaintext The live plaintext connection (ownership consumed).
   --  @param Backend The TLS backend that performs the handshake.
   --  @param Settings The TLS configuration to enforce.
   --  @param Policy The STARTTLS policy to apply.
   --  @param Identity The EHLO identity to re-announce after the upgrade.
   --  @param Hostname The reference identity to verify against.
   --  @param Pre_Tls The pre-TLS capability snapshot to supersede.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Mode The multiline strictness mode for parsing replies.
   --  @param Result The immutable outcome.
   procedure Perform
     (Plaintext : Network.Connections.Connection_Reference;
      Backend   : in out Tls_Backend'Class;
      Settings  : Tls_Settings;
      Policy    : Starttls_Policy;
      Identity  : Network.Ehlo_Identity;
      Hostname  : String;
      Pre_Tls   : Smtplib.Capabilities.Capability_Set;
      Context   : Network.Connections.Operation_Context;
      Mode      : Smtplib.Protocol_Replies.Parse_Mode :=
        Smtplib.Protocol_Replies.Strict;
      Result    : out Starttls_Result);

private

   package Caps renames Smtplib.Capabilities;
   package Conns renames Smtplib.Network.Connections;

   type Starttls_Result is record
      The_Outcome : Starttls_Outcome := Command_Refused;
      Reusable    : Boolean := False;
      Closed      : Boolean := False;
      Conn        : Conns.Connection_Reference := null;
      Post_Caps   : Caps.Capability_Set := Caps.Empty;
      Meta        : Tls_Metadata := No_Metadata;
      Err         : Smtplib.Errors.Error := Tls_Error (Errors.Internal_Error,
        "smtplib.tls.uninitialized");
      Notes       : Smtplib.Results.Warning_List :=
        Smtplib.Results.No_Warnings;
   end record;

   function Is_Established (R : Starttls_Result) return Boolean is
     (R.The_Outcome = Established);
   function Outcome (R : Starttls_Result) return Starttls_Outcome is
     (R.The_Outcome);
   function Session_Reusable (R : Starttls_Result) return Boolean is
     (R.Reusable);
   function Connection_Closed (R : Starttls_Result) return Boolean is
     (R.Closed);
   function Secured
     (R : Starttls_Result) return Conns.Connection_Reference is (R.Conn);
   function Post_Tls_Capabilities
     (R : Starttls_Result) return Caps.Capability_Set is (R.Post_Caps);
   function Metadata (R : Starttls_Result) return Tls_Metadata is (R.Meta);
   function Error (R : Starttls_Result) return Smtplib.Errors.Error is (R.Err);
   function Warnings
     (R : Starttls_Result) return Smtplib.Results.Warning_List is (R.Notes);

end Smtplib.Tls.Starttls;
