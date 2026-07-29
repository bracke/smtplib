--  Smtplib.Internal.Codecs -- byte-exact content-transfer codecs (section 25).
--
--  The children of this package implement the byte-exact, streaming, and
--  deterministic codecs the message/MIME and serialization layers rely on:
--  base64 (RFC 4648), quoted-printable (RFC 2045), encoded words (RFC 2047),
--  and header folding (RFC 5322). Each codec computes its output size exactly
--  or as a safe upper bound, handles empty input, and -- for the streaming
--  APIs -- carries the minimum state needed to split input at arbitrary buffer
--  boundaries and still produce identical output.
--
--  This parent holds only the small, pure primitives the children share:
--  the upper-case hexadecimal alphabet used by "=HH" escapes and the two
--  line-ending characters. It carries no state.
package Smtplib.Internal.Codecs with SPARK_Mode => On is

   pragma Pure;

   --  Upper-case hexadecimal digits, indexed by nibble value.
   Hex_Digits : constant array (Smtplib.Octet range 0 .. 15) of Character :=
     "0123456789ABCDEF";

   --  Carriage return and line feed as Character values, so codec bodies never
   --  reach for a locale-dependent name.
   CR_Char : constant Character := Character'Val (13);
   LF_Char : constant Character := Character'Val (10);

   --  Whether C is a hexadecimal digit (either case).
   --  @param C The character to test.
   --  @return True when C is 0-9, A-F, or a-f.
   function Is_Hex_Digit (C : Character) return Boolean is
     (C in '0' .. '9' | 'A' .. 'F' | 'a' .. 'f');

   --  The numeric value of a hexadecimal digit.
   --  @param C A hexadecimal digit (either case).
   --  @return The value 0 .. 15.
   function Hex_Value (C : Character) return Smtplib.Octet is
     (case C is
         when '0' .. '9' => Smtplib.Octet (Character'Pos (C) - Character'Pos ('0')),
         when 'A' .. 'F' => Smtplib.Octet (Character'Pos (C) - Character'Pos ('A') + 10),
         when 'a' .. 'f' => Smtplib.Octet (Character'Pos (C) - Character'Pos ('a') + 10),
         when others     => 0)
     with Pre => Is_Hex_Digit (C);

end Smtplib.Internal.Codecs;
