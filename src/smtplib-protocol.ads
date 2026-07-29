--  Smtplib.Protocol -- root of the private SMTP protocol layer (sections 27,
--  33, 34, 45).
--
--  This package and its children implement the on-wire SMTP client protocol:
--  typed command framing (never raw caller strings, section 45), the explicit
--  session state machine and its central transition validator (section 27), the
--  DATA transformer that dot-stuffs and canonicalizes a message body (section
--  33), and BDAT chunk framing (section 34). Like Smtplib.Internal, this layer
--  is implementation detail: its units are documented for internal use and are
--  deliberately kept OFF the required public surface in tools/check_smtplib, so
--  the test crate can drive them directly while they stay unsupported API.
--
--  The root holds only the two small primitives every child shares: the octet
--  sink -- the abstract ordered destination the DATA and BDAT engines write to,
--  so their output can be captured, redirected, or driven straight to a
--  connection without either engine knowing what a socket is -- and a
--  locale-neutral decimal formatter used to render BDAT lengths and numeric
--  command operands. It carries no state.
package Smtplib.Protocol is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Octet sink
   ---------------------------------------------------------------------------

   --  An ordered destination for on-wire octets. A sink accepts octets in
   --  order and reports, per call, whether it took the whole slice: Put sets Ok
   --  True only when every octet of Data was accepted, so a streaming producer
   --  (the DATA or BDAT engine) can stop cleanly the instant a downstream write
   --  fails rather than corrupting the stream or looping. Implementations are
   --  provided by callers (a capturing buffer, a failing double for fault
   --  injection, or a connection-backed sink). Limited: a sink is an
   --  exclusive-owner stream, never copied.
   type Octet_Sink is limited interface;

   --  Write Data to the sink in order.
   --  @param Sink The sink, advanced in place.
   --  @param Data The octets to append.
   --  @param Ok True if and only if every octet of Data was accepted.
   procedure Put
     (Sink : in out Octet_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean) is abstract;

   ---------------------------------------------------------------------------
   --  Numeric formatting
   ---------------------------------------------------------------------------

   --  The decimal image of a count, with no leading space and no sign -- unlike
   --  'Image, which prefixes a space. Used to render a BDAT chunk length and
   --  any numeric command operand exactly as it must appear on the wire.
   --  @param Value The non-negative value to render.
   --  @return The decimal digits of Value ("0" for zero).
   function Decimal (Value : Smtplib.Octet_Count) return String
     with Post => Decimal'Result'Length >= 1;

end Smtplib.Protocol;
