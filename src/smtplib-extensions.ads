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
