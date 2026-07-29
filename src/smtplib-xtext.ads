--  Smtplib.Xtext -- RFC 3461 xtext encoding (section 11).
--
--  DSN parameters that must survive transport unmangled -- ENVID and ORCPT --
--  are carried in "xtext" form. A byte that is a printable US-ASCII graphic
--  (33 .. 126) is written as itself, except for '+' and '=' which are always
--  escaped; every other byte is written as '+' followed by two upper-case
--  hexadecimal digits. This package is the single, byte-exact codec for that
--  form: Encode never emits an illegal xtext string, and Decode accepts exactly
--  the strings Encode can produce and rejects everything else.
--
--  The codec is pure and total on its inputs: Encode maps any octet sequence to
--  a valid xtext String, and the pair round-trips exactly. Decoding is gated on
--  Is_Xtext so a malformed string never yields a silent partial result.
package Smtplib.Xtext is

   pragma Preelaborate;

   --  Encode raw octets as an xtext String (RFC 3461). The result contains only
   --  graphic US-ASCII and is always valid xtext.
   --  @param Data The octets to encode.
   --  @return The xtext encoding of Data.
   function Encode (Data : Smtplib.Octet_Array) return String;

   --  Whether Text is a well-formed xtext string: only graphic US-ASCII, with
   --  '+' introducing exactly two upper-case hex digits and no bare '+' or '='.
   --  @param Text The candidate xtext.
   --  @return True when Text can be decoded.
   function Is_Xtext (Text : String) return Boolean;

   --  The number of octets Decode would produce for a valid xtext string.
   --  @param Text A valid xtext string.
   --  @return The decoded octet count.
   function Decoded_Length (Text : String) return Natural
     with Pre => Is_Xtext (Text);

   --  Decode a valid xtext string back to the original octets.
   --  @param Text A valid xtext string.
   --  @return The decoded octets (length Decoded_Length (Text)).
   function Decode (Text : String) return Smtplib.Octet_Array
     with Pre => Is_Xtext (Text);

end Smtplib.Xtext;
