--  Smtplib.Protocol.Bdat -- BDAT chunk framing (section 34).
--
--  BDAT (RFC 3030 CHUNKING) replaces the DATA dot-stuffing dance with
--  length-prefixed chunks: each chunk is announced by a "BDAT <n>" command whose
--  <n> is the EXACT octet count of the payload that immediately follows, and the
--  final chunk is marked "BDAT <n> LAST". Because the length is declared up
--  front there is no in-band terminator and therefore NO dot transparency and NO
--  CRLF canonicalization -- the payload is opaque, which is exactly what a
--  BINARYMIME body needs. This is deliberately distinct from the DATA path in
--  Smtplib.Protocol.Data.
--
--  This unit frames a whole message into chunks of a bounded size, emits each
--  chunk's header (built through Smtplib.Protocol.Commands, so the only way a
--  BDAT command reaches the wire is still the typed command framing) and its
--  payload to an Octet_Sink, and -- for the correlated send -- awaits one reply
--  per chunk before emitting the next (V1 does NOT pipeline BDAT). The declared
--  length always equals the emitted length. A zero-length message is a single
--  "BDAT 0 LAST" chunk. Loss after the LAST payload but before its reply is
--  reported as unknown acceptance, never as success.
--
--  Task-safety: not concurrently callable; the caller owns the sink and the
--  acknowledger for the duration of a send.

package Smtplib.Protocol.Bdat is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Pure framing helpers
   ---------------------------------------------------------------------------

   --  How many BDAT frames a message of Total octets needs at the given chunk
   --  size, including the final LAST frame. A zero-length message is one frame.
   --  @param Total The message length in octets.
   --  @param Chunk_Size The maximum payload octets per chunk.
   --  @return The number of BDAT frames (at least one).
   function Chunk_Count
     (Total : Smtplib.Octet_Count; Chunk_Size : Positive) return Positive;

   --  The exact on-wire header octets for one chunk: "BDAT <n>\r\n" or
   --  "BDAT <n> LAST\r\n". Empty if the (always-short) header somehow overflows.
   --  @param Length The declared payload length of the chunk.
   --  @param Last Whether this is the final chunk.
   --  @return The header octets including the terminating CRLF.
   function Header
     (Length : Smtplib.Octet_Count; Last : Boolean) return Smtplib.Octet_Array;

   ---------------------------------------------------------------------------
   --  Framing to a sink (no reply correlation) -- for tests and pre-staging
   ---------------------------------------------------------------------------

   --  Frame the whole Message into BDAT chunks and write every header and
   --  payload to Sink, in order, without awaiting any reply. Emitted returns the
   --  total payload octets written, which always equals Message'Length on
   --  success. Ok is False the moment a sink write is refused.
   --  @param Message The whole (opaque) message octets.
   --  @param Chunk_Size The maximum payload octets per chunk.
   --  @param Sink The destination for headers and payloads.
   --  @param Ok True when every octet was accepted.
   --  @param Emitted The total payload octets written.
   procedure Frame
     (Message    : Smtplib.Octet_Array;
      Chunk_Size : Positive;
      Sink       : in out Smtplib.Protocol.Octet_Sink'Class;
      Ok         : out Boolean;
      Emitted    : out Smtplib.Octet_Count);

   ---------------------------------------------------------------------------
   --  Correlated send (one reply per chunk)
   ---------------------------------------------------------------------------

   --  The outcome of awaiting one chunk's reply.
   type Ack_Result is
     (Ack_Accepted,   --  a positive reply for this chunk
      Ack_Rejected,   --  a negative reply; the transaction must stop
      Ack_Lost);      --  the reply could not be obtained (connection lost)

   --  The caller-supplied means of obtaining the server's reply for the chunk
   --  just sent. The Bdat engine writes a chunk, then calls this exactly once to
   --  correlate the chunk with its reply before sending the next.
   type Chunk_Acknowledger is limited interface;

   --  Obtain the reply for the chunk just written.
   --  @param Ack The acknowledger, advanced in place.
   --  @param Result The reply disposition for the chunk.
   procedure Await_Chunk_Ack
     (Ack    : in out Chunk_Acknowledger;
      Result : out Ack_Result) is abstract;

   --  The overall outcome of a correlated BDAT send.
   type Send_Outcome is
     (All_Accepted,     --  every chunk, including LAST, was accepted
      Chunk_Rejected,   --  a chunk got a negative reply; the send stopped
      Send_Failed,      --  a sink write was refused
      Ack_Unknown);     --  a reply was lost -- acceptance is unknown (esp. after
                        --  the LAST payload but before its reply, section 34)

   --  Send the whole Message as BDAT chunks with strict correlation: emit a
   --  chunk (header then payload), await its single reply, and only then emit
   --  the next; stop on the first rejection or lost reply. A zero-length message
   --  is sent as one "BDAT 0 LAST" chunk. Emitted returns the total payload
   --  octets written (equal to Message'Length when Outcome is All_Accepted).
   --  @param Message The whole (opaque) message octets.
   --  @param Chunk_Size The maximum payload octets per chunk.
   --  @param Sink The destination for headers and payloads.
   --  @param Ack The per-chunk reply source.
   --  @param Outcome The overall send outcome.
   --  @param Emitted The total payload octets written.
   procedure Send_Message
     (Message    : Smtplib.Octet_Array;
      Chunk_Size : Positive;
      Sink       : in out Smtplib.Protocol.Octet_Sink'Class;
      Ack        : in out Chunk_Acknowledger'Class;
      Outcome    : out Send_Outcome;
      Emitted    : out Smtplib.Octet_Count);

end Smtplib.Protocol.Bdat;
