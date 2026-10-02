--  Smtplib.Backends.Ssllib_Tls -- a real TLS backend, over `ssllib`.
--
--  This is the concrete provider the default backend's documentation describes
--  as future work: a separate adapter implementing `Smtplib.Tls.Tls_Backend`,
--  injected through Configuration.Make_Runtime exactly as the host/network and
--  crypto/random backends are. Wiring it replaces the fail-closed placeholder
--  and makes implicit TLS, STARTTLS submission, and SCRAM-SHA-256-PLUS's live
--  channel binding all work.
--
--  `ssllib` is Ada. There is no C library to link, no OpenSSL, no binding, and
--  no initialization to get wrong; it performs no input or output of its own
--  and is handed this stack's plaintext connection as its transport.
--
--  **What this backend can and cannot enforce**, because the honesty rule in
--  section 15 makes that the load-bearing part:
--
--    * TLS 1.3 and restricted TLS 1.2 (ECDHE, AEAD, extended master secret) --
--      both enforced.
--    * Peer and hostname verification -- always. There is no way to switch
--      them off, so a configuration asking for that is refused rather than
--      quietly honoured; see `Verifies_Peer` below.
--    * System trust and a custom PEM file or directory -- enforced.
--    * Channel binding -- `tls-exporter` (RFC 9266) and `tls-server-end-point`
--      (RFC 5929), which is what SCRAM-SHA-256-PLUS needs.
--    * Client certificates -- enforced.
--    * Revocation -- **not** claimed. `ssllib` evaluates stapled OCSP evidence
--      when a policy asks for it, but this backend has no way to fetch a
--      response or a CRL, and claiming a check it cannot perform is exactly
--      what the capability declaration exists to prevent.
with Smtplib.Errors;
with Smtplib.Network;
with Smtplib.Network.Connections;
with Smtplib.Tls;

package Smtplib.Backends.Ssllib_Tls is

   --  The backend. Limited (a backend has identity and is never copied) and
   --  stateless: every handshake owns its own configuration and trust
   --  snapshot, so two connections share nothing and one cannot alter the
   --  other's policy.
   type Ssllib_Backend is
     limited new Smtplib.Tls.Tls_Backend with null record;

   --  A fresh backend.
   --  @return The stateless backend.
   function Make return Ssllib_Backend;

   --  Perform the handshake and, on success, hand back an encrypting
   --  connection that owns the plaintext one.
   --
   --  Fails closed on anything it cannot enforce: a request to skip peer or
   --  hostname verification returns Handshake_Unsupported without touching the
   --  connection, and a verification failure returns
   --  Handshake_Verification_Failed. `Secured` is null on every status but
   --  Handshake_Ok, and the plaintext connection is left for the caller to
   --  close.
   --  @param Backend The backend (stateless; unchanged).
   --  @param Plaintext The live plaintext connection to secure.
   --  @param Settings The TLS configuration to enforce.
   --  @param Hostname The reference identity to verify the certificate against.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Secured The encrypting connection on success, otherwise null.
   --  @param Metadata The handshake metadata, populated on success.
   --  @param Status The handshake outcome.
   overriding procedure Establish
     (Backend   : in out Ssllib_Backend;
      Plaintext : Network.Connections.Connection_Reference;
      Settings  : Smtplib.Tls.Tls_Settings;
      Hostname  : String;
      Context   : Network.Connections.Operation_Context;
      Secured   : out Network.Connections.Connection_Reference;
      Metadata  : out Smtplib.Tls.Tls_Metadata;
      Status    : out Smtplib.Tls.Handshake_Status);

   --  What this backend actually enforces. Revocation is deliberately False;
   --  everything else in the TLS group is True. See the package comment.
   --  @param Backend The backend (unused; the declaration is a constant).
   --  @return The capability declaration.
   function Capabilities
     (Backend : Ssllib_Backend) return Backend_Capabilities;

   --  The structured error for a configuration this backend cannot enforce:
   --  TLS domain, kind Unsupported, dotted key
   --  smtplib.tls.verification-cannot-be-disabled.
   --  @return The error.
   function Cannot_Disable_Verification_Error return Errors.Error;

end Smtplib.Backends.Ssllib_Tls;
