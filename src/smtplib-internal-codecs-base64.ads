--  Smtplib.Internal.Codecs.Base64 -- byte-exact base64 (RFC 4648).
--
--  Encoding is canonical: the 64-character alphabet A-Z a-z 0-9 + /, with '='
--  padding so the output length is always a multiple of four. The core codec
--  emits an unbroken run of base64 characters and never inserts line breaks;
--  MIME line wrapping is a serialization concern applied by a later layer, and
--  keeping it out here lets the RFC 2047 encoded-word layer reuse this codec
--  directly.
--
--  Two APIs are offered. The one-shot Encode/Decode map a whole octet array to
--  or from a String. The streaming API (New_Encoder/Update_Encode/Finish_Encode
--  and the decoder equivalents) carries the 0-2 octet (or 0-3 character) group
--  that straddles a chunk boundary, so feeding the same input as one chunk,
--  byte by byte, or split at any boundary yields identical output.
--
--  Decoding is validated: Is_Valid rejects non-alphabet characters, malformed
--  padding, and -- unless the lenient MIME mode is requested -- embedded
--  whitespace. In lenient mode CR, LF, TAB, and SPACE are skipped, matching the
--  transport-encoded body a MIME reader would see.
package Smtplib.Internal.Codecs.Base64 with SPARK_Mode => On is

   pragma Preelaborate;

   --  The codec operates on bounded in-memory buffers. These ceilings keep the
   --  exact-size / significant-character arithmetic (4 * ceil (n / 3) and the
   --  decoded-length count) provably within Natural. They sit far above any real
   --  one-shot call or streaming chunk -- roughly 1.5-2 GB in a single call -- so
   --  they never trigger in practice; the streaming API exists precisely so large
   --  content is fed in bounded chunks rather than one enormous array.
   Max_Encode_Input : constant := 1_500_000_000;
   Max_Decode_Input : constant := 2_000_000_000;

   ---------------------------------------------------------------------------
   --  Exact output-size calculation
   ---------------------------------------------------------------------------

   --  The exact number of base64 characters Encode produces for Input_Length
   --  octets: 4 * ceil (Input_Length / 3).
   --  @param Input_Length The number of octets to encode.
   --  @return The exact encoded length in characters.
   function Encoded_Length (Input_Length : Natural) return Natural is
     (Input_Length / 3 * 4 + (if Input_Length mod 3 = 0 then 0 else 4))
     with Pre => Input_Length <= Max_Encode_Input;

   ---------------------------------------------------------------------------
   --  One-shot encode / decode
   ---------------------------------------------------------------------------

   --  Encode octets as canonical padded base64 (no line breaks). Empty input
   --  encodes to the empty string.
   --  @param Data The octets to encode.
   --  @return The base64 encoding of Data.
   function Encode (Data : Smtplib.Octet_Array) return String
     with Pre  => Data'Length <= Max_Encode_Input,
          Post => Encode'Result'Length = Encoded_Length (Data'Length);

   --  Whether Text is a well-formed base64 string this codec can decode.
   --  @param Text The candidate base64.
   --  @param Lenient When True, embedded CR/LF/TAB/SPACE are ignored.
   --  @return True when Text decodes to a definite octet sequence.
   function Is_Valid (Text : String; Lenient : Boolean := False) return Boolean;

   --  The number of octets Decode produces for a valid base64 string.
   --  @param Text A valid base64 string.
   --  @param Lenient Same interpretation as Is_Valid.
   --  @return The decoded octet count.
   function Decoded_Length (Text : String; Lenient : Boolean := False) return Natural
     with Pre => Is_Valid (Text, Lenient) and then Text'Length <= Max_Decode_Input;

   --  Decode a valid base64 string back to octets.
   --  @param Text A valid base64 string.
   --  @param Lenient Same interpretation as Is_Valid.
   --  @return The decoded octets (length Decoded_Length (Text, Lenient)).
   function Decode (Text : String; Lenient : Boolean := False) return Smtplib.Octet_Array
     with Pre  => Is_Valid (Text, Lenient) and then Text'Length <= Max_Decode_Input,
          Post => Decode'Result'Length = Decoded_Length (Text, Lenient);

   ---------------------------------------------------------------------------
   --  Streaming encode with carry state
   ---------------------------------------------------------------------------

   --  Bounded carry state for incremental encoding: it holds the 0, 1, or 2
   --  input octets of a group that has not yet been emitted as four characters.
   type Encoder_State is private;

   --  A fresh encoder that has emitted nothing.
   --  @return An encoder with no pending octets.
   function New_Encoder return Encoder_State;

   --  How many input octets are held pending in the current group (0 .. 2).
   --  @param State The encoder to inspect.
   --  @return The pending octet count.
   function Pending_Octets (State : Encoder_State) return Natural
     with Post => Pending_Octets'Result <= 2;

   --  The exact number of characters Update_Encode emits for an input chunk of
   --  Input_Length octets given the current pending count.
   --  @param State The encoder about to be updated.
   --  @param Input_Length The chunk length in octets.
   --  @return The exact character count Update_Encode will write.
   function Update_Output_Length
     (State : Encoder_State; Input_Length : Natural) return Natural
     is ((Pending_Octets (State) + Input_Length) / 3 * 4)
     with Pre => Input_Length <= Max_Encode_Input;

   --  Encode one input chunk, emitting only the characters of the groups that
   --  complete; a partial trailing group is carried in State.
   --  @param State The encoder carry state, updated in place.
   --  @param Input The chunk of octets to encode.
   --  @param Output The buffer to receive the emitted characters.
   --  @param Last The last index of Output written (Output'First - 1 if none).
   procedure Update_Encode
     (State  : in out Encoder_State;
      Input  : Smtplib.Octet_Array;
      Output : out String;
      Last   : out Natural)
     with Relaxed_Initialization => Output,
          Pre  => Input'Length <= Max_Encode_Input
                  and then Output'Length >= Update_Output_Length (State, Input'Length),
          Post => Last = Output'First - 1
                    + Update_Output_Length (State'Old, Input'Length)
                  and then Pending_Octets (State) =
                    (Pending_Octets (State'Old) + Input'Length) mod 3
                  and then Output (Output'First .. Last)'Initialized;

   --  The number of characters Finish_Encode emits: 4 when a partial group is
   --  pending (it is padded), 0 otherwise.
   --  @param State The encoder about to be finished.
   --  @return 0 or 4.
   function Finish_Output_Length (State : Encoder_State) return Natural
     is (if Pending_Octets (State) = 0 then 0 else 4);

   --  Flush the final partial group with canonical '=' padding.
   --  @param State The encoder carry state, cleared in place.
   --  @param Output The buffer to receive the final characters.
   --  @param Last The last index of Output written.
   procedure Finish_Encode
     (State  : in out Encoder_State;
      Output : out String;
      Last   : out Natural)
     with Relaxed_Initialization => Output,
          Pre  => Output'Length >= Finish_Output_Length (State),
          Post => Pending_Octets (State) = 0
                  and then Last in Output'First - 1 .. Output'Last
                  and then Last = Output'First - 1 + Finish_Output_Length (State'Old)
                  and then Output (Output'First .. Last)'Initialized;

   ---------------------------------------------------------------------------
   --  Streaming decode with carry state
   ---------------------------------------------------------------------------

   --  Bounded carry state for incremental decoding: it holds the 0 .. 3 base64
   --  characters of a quantum that has not yet produced its octets, plus the
   --  padding and failure bookkeeping.
   type Decoder_State is private;

   --  A fresh decoder.
   --  @param Lenient When True, embedded CR/LF/TAB/SPACE are ignored.
   --  @return A decoder that has consumed nothing.
   function New_Decoder (Lenient : Boolean := False) return Decoder_State;

   --  Whether the decoder has seen input it cannot accept. Once failed it stays
   --  failed and produces no further output.
   --  @param State The decoder to inspect.
   --  @return True when a malformed character or padding was seen.
   function Is_Failed (State : Decoder_State) return Boolean;

   --  A safe upper bound on the octets Update_Decode may emit for a chunk of
   --  Input_Length characters.
   --  @param State The decoder about to be updated.
   --  @param Input_Length The chunk length in characters.
   --  @return An upper bound on emitted octets.
   function Update_Output_Bound
     (State : Decoder_State; Input_Length : Natural) return Natural;

   --  Decode one input chunk, emitting the octets of the quanta that complete.
   --  If Output is too small the decoder is marked failed rather than writing
   --  out of range.
   --  @param State The decoder carry state, updated in place.
   --  @param Input The chunk of base64 characters.
   --  @param Output The buffer to receive decoded octets.
   --  @param Last The last index of Output written (Output'First - 1 if none).
   procedure Update_Decode
     (State  : in out Decoder_State;
      Input  : String;
      Output : out Smtplib.Octet_Array;
      Last   : out Natural)
     with Relaxed_Initialization => Output,
          Post => Last in Output'First - 1 .. Output'Last
                  and then Output (Output'First .. Last)'Initialized;

   --  Finish decoding, reporting whether the whole stream was well-formed
   --  (ended on a quantum boundary with valid padding).
   --  @param State The decoder carry state, marked terminal in place.
   --  @param Valid True when the complete input was valid base64.
   procedure Finish_Decode (State : in out Decoder_State; Valid : out Boolean);

private

   type Encoder_State is record
      B0, B1  : Smtplib.Octet := 0;
      Pending : Natural := 0;
   end record
     with Dynamic_Predicate => Encoder_State.Pending <= 2;

   type Decoder_State is record
      V0, V1, V2 : Smtplib.Octet := 0;
      Count      : Natural := 0;   --  base64 characters accumulated (0 .. 3)
      Pads       : Natural := 0;   --  '=' seen for the current quantum (0 .. 2)
      Done       : Boolean := False;
      Failed     : Boolean := False;
      Lenient    : Boolean := False;
   end record
     with Dynamic_Predicate =>
       Decoder_State.Count <= 3 and then Decoder_State.Pads <= 2;

   function Pending_Octets (State : Encoder_State) return Natural is
     (State.Pending);

   function Is_Failed (State : Decoder_State) return Boolean is (State.Failed);

end Smtplib.Internal.Codecs.Base64;
