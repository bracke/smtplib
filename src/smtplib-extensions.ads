--  Smtplib.Extensions -- statically linked extension interfaces (section 44).
--
--  The library is extended only through compile-time interfaces implemented by
--  the caller and linked statically. There is no plugin system and no dynamic
--  loading. This package declares the extension points whose types are already
--  available at the foundational layer; the remaining extension points are
--  introduced in later phases, once the types they depend on exist.
--
--  Each interface is limited: an extension object has identity and is never
--  copied.
with Smtplib.Diagnostics;

package Smtplib.Extensions is

   pragma Preelaborate;

   --  A source of unpredictable octets (for boundaries, message identifiers,
   --  and authentication nonces). Implemented by a backend; the default lives
   --  in a later phase.
   type Random_Source is limited interface;

   --  Fill Buffer entirely with unpredictable octets.
   --  @param Source The random source.
   --  @param Buffer The buffer to fill; every element is written.
   procedure Fill (Source : in out Random_Source; Buffer : out Octet_Array)
     is abstract;

   --  A composable destination for serialized octets. Later phases add the
   --  built-in sinks (bounded-memory, file, counting, hashing, and the SMTP
   --  DATA and BDAT adapters); this is only the neutral interface.
   type Octet_Sink is limited interface;

   --  Write Data to the sink.
   --  @param Sink The destination.
   --  @param Data The octets to write.
   procedure Write (Sink : in out Octet_Sink; Data : Octet_Array) is abstract;

   --  Finish writing and release any sink resources. Idempotent.
   --  @param Sink The destination.
   procedure Close (Sink : in out Octet_Sink) is abstract;

   --  A destination for already-redacted diagnostic events. Privacy filtering
   --  happens before the event reaches a sink (invariant DIAG-002); a sink
   --  therefore never performs redaction itself.
   type Diagnostic_Sink is limited interface;

   --  Emit one diagnostic event.
   --  @param Sink The diagnostic destination.
   --  @param Event The already-redacted event to record.
   procedure Emit
     (Sink  : in out Diagnostic_Sink;
      Event : Smtplib.Diagnostics.Event) is abstract;

   --  The lifecycle phase a progress update reports. Non-authoritative: a
   --  progress phase carries no protocol meaning and never drives logic.
   type Progress_Phase is
     (Progress_Resolving,       --  resolving the destination host
      Progress_Connecting,      --  opening the transport
      Progress_Securing,        --  negotiating TLS
      Progress_Negotiating,     --  greeting + EHLO capability negotiation
      Progress_Authenticating,  --  authenticating
      Progress_Sending_Envelope, --  MAIL FROM / RCPT TO
      Progress_Serializing,     --  serializing the message content
      Progress_Transmitting,    --  transferring content (DATA / BDAT)
      Progress_Finalizing,      --  awaiting the final acceptance reply
      Progress_Completed);      --  the attempt finished

   --  An immutable, non-sensitive progress snapshot (section 41). Every field
   --  is a count or a phase: a progress update never carries an address, a
   --  subject, a body, a filename, a path, or a secret, so it is privacy-safe
   --  under every mode by construction (invariant DIAG-002).
   type Progress_Update is record
      Phase                : Progress_Phase := Progress_Connecting;
      --  How many message octets have been serialized so far.
      Bytes_Serialized     : Smtplib.Octet_Count := 0;
      --  How many message octets have been handed to the transport so far.
      Bytes_Transmitted    : Smtplib.Octet_Count := 0;
      --  The known total content size, when it is known (Has_Total).
      Known_Total          : Smtplib.Octet_Count := 0;
      Has_Total            : Boolean := False;
      --  How many recipients have been processed so far.
      Recipients_Processed : Natural := 0;
      --  The one-based attempt number this update belongs to.
      Attempt              : Smtplib.Attempt_Count := 1;
   end record;

   --  A destination for progress updates. Progress is separate from
   --  diagnostics: it is non-authoritative (invariant DIAG-001), privacy-safe,
   --  and its callback exceptions are contained (a failing progress sink is
   --  disabled and a warning is emitted).
   type Progress_Sink is limited interface;

   --  Report one progress update.
   --  @param Sink The progress destination.
   --  @param Update The non-sensitive progress snapshot.
   procedure Report
     (Sink   : in out Progress_Sink;
      Update : Progress_Update) is abstract;

   --  Extension points introduced by later phases, each a statically linked
   --  interface or signature package, listed here so the surface is discovered
   --  in one place:
   --
   --  Charset_Codec           -- Phase 3  (codecs)
   --  Idn_Adapter             -- Phase 2  (internationalized domain names)
   --  Content_Source          -- Phase 8  (message sources)
   --  Spool_Store             -- Phase 12 (spooling backends)
   --  Auth_Mechanism          -- Phase 14 (authentication mechanisms)
   --  Smtp_Parameter_Extension -- Phase 16 (typed MAIL/RCPT parameters)
   --  Network_Backend         -- Phase 5  (backend-neutral network)
   --  Tls_Backend             -- Phase 13 (backend-neutral TLS)

end Smtplib.Extensions;
