--  Smtplib.Serialization.Sinks -- composable built-in octet sinks for the
--  streaming serializer (section 24).
--
--  Every sink here is a concrete implementation of the Phase-6 ordered octet
--  destination Smtplib.Protocol.Octet_Sink, so the serializer -- which writes to
--  an Octet_Sink'Class -- can drive any of them, and they compose: an adapter
--  sink wraps a downstream sink and transforms the octet stream on the way
--  through. Each sink is limited (an exclusive-owner stream) and deterministic.
--
--  The terminal sinks (counting, null, bounded memory, Ada stream, hashing) are
--  end points that consume octets. The adapter sinks (SMTP DATA, SMTP BDAT) sit
--  BETWEEN the serializer and a downstream sink and add transport framing that
--  the MIME serializer must never add itself (invariant SER-003): the DATA
--  adapter dot-stuffs and appends the CRLF "." CRLF terminator, the BDAT adapter
--  length-prefixes fixed-size chunks. Both defer that framing to an explicit
--  Finish, mirroring the Protocol.Data / Protocol.Bdat lifecycle: the serializer
--  streams the bare canonical message through the adapter, then the caller calls
--  Finish once to complete the transport payload.
--
--  The file sink lives in the child Smtplib.Serialization.Sinks.Files, which
--  isolates host file I/O exactly as the file content source does.
with Ada.Streams;
with Smtplib.Protocol;
with Smtplib.Protocol.Data;

package Smtplib.Serialization.Sinks is

   pragma Preelaborate;

   --  The sink interface every built-in sink implements. Re-exported from the
   --  protocol layer so callers of the serializer need only this with-clause.
   subtype Octet_Sink is Smtplib.Protocol.Octet_Sink;

   ---------------------------------------------------------------------------
   --  Counting sink: counts octets, keeps nothing
   ---------------------------------------------------------------------------

   --  A sink that accepts every octet and only counts them. Used to verify the
   --  serialized byte count against a plan's exact size.
   type Counting_Sink is new Smtplib.Protocol.Octet_Sink with private;

   overriding procedure Put
     (Sink : in out Counting_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean);

   --  The number of octets seen so far.
   --  @param Sink The counting sink.
   --  @return The running octet total.
   function Count (Sink : Counting_Sink) return Smtplib.Octet_Count;

   ---------------------------------------------------------------------------
   --  Null sink: validation only, discards octets
   ---------------------------------------------------------------------------

   --  A sink that accepts and discards every octet. Used to validate that a
   --  message serializes without materializing any output.
   type Null_Sink is new Smtplib.Protocol.Octet_Sink with private;

   overriding procedure Put
     (Sink : in out Null_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean);

   --  The number of octets discarded so far.
   function Count (Sink : Null_Sink) return Smtplib.Octet_Count;

   ---------------------------------------------------------------------------
   --  Bounded-memory sink: accumulate into a caller buffer
   ---------------------------------------------------------------------------

   --  A sink that writes octets into a caller-owned buffer. A Put that would
   --  overrun the buffer is refused entirely (Ok False) and the sink is marked
   --  overflowed; no octet is ever written past the buffer's end.
   type Memory_Sink (Buffer : not null access Smtplib.Octet_Array) is
     limited new Smtplib.Protocol.Octet_Sink with private;

   overriding procedure Put
     (Sink : in out Memory_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean);

   --  How many octets have been written into the buffer.
   --  @param Sink The memory sink.
   --  @return The used length (Buffer (Buffer'First .. Buffer'First + Length - 1)
   --     holds the serialized octets).
   function Length (Sink : Memory_Sink) return Natural;

   --  Whether a Put was ever refused because the buffer was too small.
   function Overflowed (Sink : Memory_Sink) return Boolean;

   --  The written octets so far, as a String (one character per octet). Handy
   --  for byte-exact comparison in tests.
   function To_String (Sink : Memory_Sink) return String;

   ---------------------------------------------------------------------------
   --  Ada-stream sink: write octets to a Root_Stream_Type'Class
   ---------------------------------------------------------------------------

   --  A sink that writes octets straight to an Ada stream. A stream write that
   --  raises is caught and reported as Ok False; no exception escapes.
   type Stream_Sink
     (Target : not null access Ada.Streams.Root_Stream_Type'Class) is
     limited new Smtplib.Protocol.Octet_Sink with private;

   overriding procedure Put
     (Sink : in out Stream_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean);

   --  The number of octets written to the stream so far.
   function Count (Sink : Stream_Sink) return Smtplib.Octet_Count;

   ---------------------------------------------------------------------------
   --  Hashing sink: feed a digest through a caller observer
   ---------------------------------------------------------------------------

   --  A digest observer the hashing sink feeds. Keeping the digest behind this
   --  limited interface keeps any concrete hash library (cryptolib) out of the
   --  runtime crate: the runtime sink only calls Update.
   type Hash_Observer is limited interface;

   --  Absorb the next octets into the digest.
   --  @param Observer The digest, advanced in place.
   --  @param Data The octets to absorb.
   procedure Update
     (Observer : in out Hash_Observer;
      Data     : Smtplib.Octet_Array) is abstract;

   --  A sink that both counts octets and feeds them to a digest observer, then
   --  passes them through to a downstream sink (so hashing can observe a stream
   --  without consuming it). The downstream may be a null sink when only the
   --  digest matters.
   type Hashing_Sink
     (Observer   : not null access Hash_Observer'Class;
      Downstream : not null access Smtplib.Protocol.Octet_Sink'Class) is
     limited new Smtplib.Protocol.Octet_Sink with private;

   overriding procedure Put
     (Sink : in out Hashing_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean);

   --  The number of octets hashed so far.
   function Count (Sink : Hashing_Sink) return Smtplib.Octet_Count;

   ---------------------------------------------------------------------------
   --  SMTP DATA adapter: dot-stuff + terminate at the transport boundary
   ---------------------------------------------------------------------------

   --  A sink that wraps the Phase-6 DATA transformer: every octet the serializer
   --  writes is dot-transparency-stuffed and streamed to Downstream, and Finish
   --  appends the CRLF "." CRLF terminator (invariant SER-003 -- this framing is
   --  applied HERE, at the transport boundary, never by the MIME serializer). The
   --  serializer's output is already canonical CRLF, so the default mode assumes
   --  CRLF and only dot-stuffs.
   type Data_Adapter
     (Downstream : not null access Smtplib.Protocol.Octet_Sink'Class) is
     limited new Smtplib.Protocol.Octet_Sink with private;

   overriding procedure Put
     (Sink : in out Data_Adapter;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean);

   --  Complete the DATA payload: flush a trailing CRLF if needed and emit the
   --  CRLF "." CRLF terminator to the downstream sink.
   --  @param Sink The adapter, finished in place.
   --  @param Ok True when the whole terminator was accepted downstream.
   procedure Finish (Sink : in out Data_Adapter; Ok : out Boolean);

   --  The number of message octets accepted from the serializer (before
   --  dot-stuffing and terminator; the downstream sink sees more).
   function Count (Sink : Data_Adapter) return Smtplib.Octet_Count;

   ---------------------------------------------------------------------------
   --  SMTP BDAT adapter: length-prefixed chunk framing
   ---------------------------------------------------------------------------

   --  The largest BDAT chunk this adapter buffers.
   Max_Bdat_Chunk : constant := 65_536;

   subtype Bdat_Chunk_Size is Positive range 1 .. Max_Bdat_Chunk;

   --  A sink that frames the serialized message into BDAT chunks (RFC 3030
   --  CHUNKING) on the downstream sink: it buffers up to Chunk_Size octets, emits
   --  "BDAT <n>" CRLF followed by the exact payload for each full chunk, and
   --  Finish emits the final "BDAT <n> LAST" chunk (invariant SER-003 -- BDAT
   --  framing is a transport concern applied HERE, never by the MIME serializer).
   --  There is no dot-stuffing and no in-band terminator: the payload is opaque.
   type Bdat_Adapter
     (Downstream : not null access Smtplib.Protocol.Octet_Sink'Class;
      Chunk_Size : Bdat_Chunk_Size) is
     limited new Smtplib.Protocol.Octet_Sink with private;

   overriding procedure Put
     (Sink : in out Bdat_Adapter;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean);

   --  Complete the framing: emit the final BDAT chunk marked LAST (a zero-length
   --  "BDAT 0 LAST" when nothing remains buffered).
   --  @param Sink The adapter, finished in place.
   --  @param Ok True when the final chunk was accepted downstream.
   procedure Finish (Sink : in out Bdat_Adapter; Ok : out Boolean);

   --  The total payload octets framed so far (chunk headers excluded).
   function Payload_Count (Sink : Bdat_Adapter) return Smtplib.Octet_Count;

private

   type Counting_Sink is new Smtplib.Protocol.Octet_Sink with record
      Total : Smtplib.Octet_Count := 0;
   end record;

   type Null_Sink is new Smtplib.Protocol.Octet_Sink with record
      Total : Smtplib.Octet_Count := 0;
   end record;

   type Memory_Sink (Buffer : not null access Smtplib.Octet_Array) is
     limited new Smtplib.Protocol.Octet_Sink with record
      Used     : Natural := 0;
      Overflow : Boolean := False;
   end record;

   type Stream_Sink
     (Target : not null access Ada.Streams.Root_Stream_Type'Class) is
     limited new Smtplib.Protocol.Octet_Sink with record
      Total : Smtplib.Octet_Count := 0;
   end record;

   type Hashing_Sink
     (Observer   : not null access Hash_Observer'Class;
      Downstream : not null access Smtplib.Protocol.Octet_Sink'Class) is
     limited new Smtplib.Protocol.Octet_Sink with record
      Total : Smtplib.Octet_Count := 0;
   end record;

   type Data_Adapter
     (Downstream : not null access Smtplib.Protocol.Octet_Sink'Class) is
     limited new Smtplib.Protocol.Octet_Sink with record
      Engine : Smtplib.Protocol.Data.Transformer :=
        Smtplib.Protocol.Data.Init (Smtplib.Protocol.Data.Assume_Crlf);
      Total  : Smtplib.Octet_Count := 0;
   end record;

   type Bdat_Adapter
     (Downstream : not null access Smtplib.Protocol.Octet_Sink'Class;
      Chunk_Size : Bdat_Chunk_Size) is
     limited new Smtplib.Protocol.Octet_Sink with record
      Held    : Natural := 0;
      Payload : Smtplib.Octet_Count := 0;
      Failed  : Boolean := False;
      Buffer  : Smtplib.Octet_Array (1 .. Max_Bdat_Chunk) := [others => 0];
   end record;

end Smtplib.Serialization.Sinks;
