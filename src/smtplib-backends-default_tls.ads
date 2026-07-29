--  Smtplib.Backends.Default_Tls -- the default TLS backend as an honest,
--  deliberately non-functional placeholder (sections 15, 43).
--
--  This unit is a DELIBERATE PLACEHOLDER, not a TLS implementation. The stack
--  ships no TLS library, so there is no concrete handshake to perform here: this
--  backend performs NO cryptography, opens NO secure channel, and writes NO
--  octets. Its Establish always fails closed with the Handshake_No_Backend
--  status and never hands back a secured connection -- it never pretends a
--  handshake succeeded (section 15 / section 43: "Fail rather than pretending to
--  enforce unsupported properties").
--
--  A real TLS backend is a FUTURE adapter: a separate provider that implements
--  Smtplib.Tls.Tls_Backend, injected through Configuration.Make_Runtime, exactly
--  as the stack already isolates the host/network and crypto/random backends.
--  Until such a provider is supplied, neither Implicit_Tls nor STARTTLS
--  submission can complete, and SCRAM-SHA-256-PLUS's live channel binding (the
--  mechanism is built and vector-tested, Phase 14) awaits it. Everything else --
--  the full protocol, message, MIME, serialization, session, transaction, auth,
--  configuration, pooling, and diagnostics stack -- is complete and tested
--  against scripted doubles with no real cryptography.
--
--  The honesty is enforced two ways. Establish fails closed (above), and the
--  capability query below reports every TLS property unsupported. That second
--  fact is load-bearing: Configuration.Finalize's backend-honesty check (Phase
--  17, Tls_Backend_Cannot_Verify) rejects any TLS-requiring configuration whose
--  declared capabilities do not actually satisfy the requested security. So an
--  application wiring only this backend for a STARTTLS or implicit-TLS
--  submission fails at finalize time and can NEVER proceed to send credentials
--  or mail believing TLS is active when it is not.
with Smtplib.Errors;
with Smtplib.Network;
with Smtplib.Network.Connections;
with Smtplib.Tls;

package Smtplib.Backends.Default_Tls is

   --  The default, deliberately unavailable TLS backend. Limited (a backend has
   --  identity and is never copied) and stateless: it holds no handshake state
   --  and needs no initialization, because it never performs a handshake.
   type Unavailable_Tls_Backend is
     limited new Smtplib.Tls.Tls_Backend with null record;

   --  A fresh placeholder backend.
   --  @return The stateless backend.
   function Make return Unavailable_Tls_Backend;

   --  Fail closed. This override performs NO TLS: it never reads or writes the
   --  plaintext connection, never negotiates anything, and never fabricates a
   --  secured connection or a completed-handshake status. It always sets Secured
   --  to null, Metadata to No_Metadata, and Status to Handshake_No_Backend,
   --  which the STARTTLS orchestration and the session engine both classify as a
   --  fail-closed TLS error (smtplib.tls.no-backend-available). Supply a concrete
   --  TLS-provider backend to actually establish TLS.
   --  @param Backend The backend (unused; it holds no state).
   --  @param Plaintext The live plaintext connection (left untouched; no octet
   --     is ever written to it).
   --  @param Settings The requested TLS configuration (ignored: nothing here can
   --     enforce it).
   --  @param Hostname The reference identity (ignored).
   --  @param Context The clock/deadline/cancellation context (ignored).
   --  @param Secured Always null: no encrypting connection is produced.
   --  @param Metadata Always No_Metadata: no handshake completed.
   --  @param Status Always Handshake_No_Backend.
   overriding procedure Establish
     (Backend   : in out Unavailable_Tls_Backend;
      Plaintext : Network.Connections.Connection_Reference;
      Settings  : Smtplib.Tls.Tls_Settings;
      Hostname  : String;
      Context   : Network.Connections.Operation_Context;
      Secured   : out Network.Connections.Connection_Reference;
      Metadata  : out Smtplib.Tls.Tls_Metadata;
      Status    : out Smtplib.Tls.Handshake_Status);

   --  The structured error this backend represents: TLS domain, TLS phase, kind
   --  Unavailable, dotted key smtplib.tls.no-backend-available. A caller that
   --  wants the error value (rather than only the Handshake_No_Backend status)
   --  can name it directly, and it matches what the orchestration surfaces.
   --  @return The no-backend-available TLS error.
   function No_Backend_Error return Errors.Error;

   --  This backend's HONEST capability declaration: it enforces nothing. Every
   --  TLS property -- TLS 1.2, TLS 1.3, system and custom trust, client
   --  certificates, channel binding, revocation -- is reported unsupported
   --  (False), and the non-TLS properties are not this backend's concern and are
   --  likewise False. This is exactly No_Capabilities; it is what makes
   --  Configuration.Finalize reject a TLS-requiring config that relies only on
   --  this backend.
   --  @param Backend The backend (unused; the declaration is a constant).
   --  @return A capability declaration that enforces no TLS property.
   function Capabilities
     (Backend : Unavailable_Tls_Backend) return Backend_Capabilities;

end Smtplib.Backends.Default_Tls;
