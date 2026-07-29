--  Smtplib.Internal.Codecs.Quoted_Printable -- byte-exact quoted-printable
--  (RFC 2045 section 6.7).
--
--  The encoder keeps line accounting so no encoded line exceeds 76 characters:
--  content is wrapped with soft line breaks (a trailing '=' before CRLF) that a
--  decoder removes. It escapes '=', control characters, and 8-bit octets as
--  "=HH", and -- crucially -- encodes SPACE and TAB that would otherwise fall
--  at the end of an encoded line, so no significant trailing whitespace is ever
--  lost. Two modes are offered: Text_Mode canonicalizes bare CR, bare LF, and
--  CRLF to a CRLF hard line break, while Binary_Mode preserves every octet and
--  encodes CR and LF as =0D and =0A.
--
--  The streaming API carries the pending whitespace octet, the pending CR (in
--  text mode), and the current column across chunk boundaries, so any splitting
--  of the input yields identical output. Empty input encodes to the empty
--  string.
package Smtplib.Internal.Codecs.Quoted_Printable with SPARK_Mode => On is

   pragma Preelaborate;

   --  How line endings are treated. Text_Mode canonicalizes CR/LF/CRLF to a
   --  hard CRLF break; Binary_Mode treats CR and LF as ordinary octets.
   type Line_Mode is (Text_Mode, Binary_Mode);

   --  The maximum length of any encoded line, excluding its CRLF (RFC 2045).
   Max_Line : constant := 76;

   --  The most octets Encode accepts in one call. Beyond this the exact-size
   --  arithmetic (6 * n + 64) would not fit in Natural; a single quoted-
   --  printable body is far smaller in every real use, so this is a documented
   --  domain bound, not a functional restriction.
   Max_Encode_Input : constant := (Natural'Last - 72) / 6;

   --  The length of the longest CRLF-delimited line in S, counting the soft
   --  break '=' but not the CRLF itself. Used to state the line-length bound.
   --  @param S The encoded text to measure.
   --  @return The longest line length.
   function Longest_Line (S : String) return Natural
     --  S is measured content: it never occupies the very top of the index
     --  range, so the scan position can advance past its end.
     with Pre => S'Last < Integer'Last;

   --  A safe upper bound on the characters Encode produces for Input_Length
   --  octets. Exactly-sized output is not attempted; callers slice to Last.
   --  @param Input_Length The number of octets to encode.
   --  @return An upper bound on the encoded length.
   function Encode_Upper_Bound (Input_Length : Natural) return Natural is
     (6 * Input_Length + 64)
     with Pre => Input_Length <= Max_Encode_Input;

   --  Encode octets as quoted-printable.
   --  @param Data The octets to encode.
   --  @param Mode Text_Mode (canonicalize line endings) or Binary_Mode.
   --  @return The quoted-printable encoding of Data.
   function Encode
     (Data : Smtplib.Octet_Array; Mode : Line_Mode := Text_Mode) return String
     with Pre => Data'Length <= Max_Encode_Input;

   ---------------------------------------------------------------------------
   --  Streaming encode with carry state
   ---------------------------------------------------------------------------

   --  Bounded carry state for incremental encoding.
   type Encoder_State is private;

   --  A fresh encoder for the given mode.
   --  @param Mode The line-ending treatment.
   --  @return An encoder that has emitted nothing.
   function New_Encoder (Mode : Line_Mode := Text_Mode) return Encoder_State;

   --  Encode one input chunk. Any whitespace or CR whose classification depends
   --  on the following octet is carried in State until the next chunk.
   --  @param State The encoder carry state, updated in place.
   --  @param Input The chunk of octets to encode.
   --  @param Output The buffer to receive characters.
   --  @param Last The last index of Output written (Output'First - 1 if none).
   procedure Update_Encode
     (State  : in out Encoder_State;
      Input  : Smtplib.Octet_Array;
      Output : out String;
      Last   : out Natural)
     with Pre  => Input'Length <= Max_Encode_Input
                  and then Output'Length >= Encode_Upper_Bound (Input'Length),
          Post => Last in Output'First - 1 .. Output'Last;

   --  Flush the carried whitespace and pending CR at end of input. Trailing
   --  whitespace is encoded; a pending CR becomes a final CRLF (text mode).
   --  @param State The encoder carry state, cleared in place.
   --  @param Output The buffer to receive the final characters.
   --  @param Last The last index of Output written.
   procedure Finish_Encode
     (State  : in out Encoder_State;
      Output : out String;
      Last   : out Natural)
     with Pre  => Output'Length >= 8,
          Post => Last in Output'First - 1 .. Output'Last;

   ---------------------------------------------------------------------------
   --  Decode
   ---------------------------------------------------------------------------

   --  Whether Text is a well-formed quoted-printable string this codec decodes:
   --  every '=' introduces two hex digits or a soft break (=CRLF or bare =LF).
   --  @param Text The candidate quoted-printable.
   --  @return True when Text decodes to a definite octet sequence.
   function Is_Valid (Text : String) return Boolean;

   --  The number of octets Decode produces for a valid quoted-printable string.
   --  @param Text A valid quoted-printable string.
   --  @return The decoded octet count.
   function Decoded_Length (Text : String) return Natural
     with Pre => Is_Valid (Text);

   --  Decode a valid quoted-printable string back to octets.
   --  @param Text A valid quoted-printable string.
   --  @return The decoded octets (length Decoded_Length (Text)).
   function Decode (Text : String) return Smtplib.Octet_Array
     with Pre  => Is_Valid (Text),
          Post => Decode'Result'Length = Decoded_Length (Text);

   ---------------------------------------------------------------------------
   --  Streaming decode with carry state
   ---------------------------------------------------------------------------

   --  Bounded carry state for incremental decoding.
   type Decoder_State is private;

   --  A fresh decoder.
   --  @return A decoder that has consumed nothing.
   function New_Decoder return Decoder_State;

   --  Whether the decoder has seen input it cannot accept.
   --  @param State The decoder to inspect.
   --  @return True when a malformed escape was seen.
   function Is_Failed (State : Decoder_State) return Boolean;

   --  Decode one input chunk. A partial "=" or "=H" escape is carried in State.
   --  @param State The decoder carry state, updated in place.
   --  @param Input The chunk of quoted-printable characters.
   --  @param Output The buffer to receive decoded octets.
   --  @param Last The last index of Output written (Output'First - 1 if none).
   procedure Update_Decode
     (State  : in out Decoder_State;
      Input  : String;
      Output : out Smtplib.Octet_Array;
      Last   : out Natural);

   --  Finish decoding, reporting whether the whole stream was well-formed (no
   --  dangling escape).
   --  @param State The decoder carry state.
   --  @param Valid True when the complete input was valid quoted-printable.
   procedure Finish_Decode (State : in out Decoder_State; Valid : out Boolean);

private

   --  The current column never exceeds the 76-octet line limit: content is soft-
   --  broken before it would, so Column stays small and column arithmetic can
   --  never overflow. The bound is part of the type so every carried state
   --  honours it.
   type Encoder_State is record
      Mode    : Line_Mode := Text_Mode;
      Column  : Natural := 0;
      Have_WS : Boolean := False;
      WS      : Smtplib.Octet := 0;
      Have_CR : Boolean := False;
   end record
     with Dynamic_Predicate => Encoder_State.Column <= 76;

   type Decode_Stage is (Normal, After_Eq, After_Eq_Hex, After_Eq_CR);

   type Decoder_State is record
      Stage  : Decode_Stage := Normal;
      Hi     : Smtplib.Octet := 0;
      Failed : Boolean := False;
   end record;

   function Is_Failed (State : Decoder_State) return Boolean is (State.Failed);

end Smtplib.Internal.Codecs.Quoted_Printable;
