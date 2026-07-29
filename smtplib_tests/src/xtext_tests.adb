with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Xtext;

package body Xtext_Tests is

   use Smtplib;
   use Smtplib.Xtext;

   function All_Octets return Octet_Array is
      R : Octet_Array (1 .. 256);
   begin
      for I in R'Range loop
         R (I) := Octet (I - 1);
      end loop;
      return R;
   end All_Octets;

   --  XTEXT-001: graphic ASCII except '+' and '=' passes through unchanged.
   procedure Test_Passthrough (T : in out Fixture) is
      pragma Unreferenced (T);
      Data : constant Octet_Array :=
        [Octet (Character'Pos ('r')), Octet (Character'Pos ('f')),
         Octet (Character'Pos ('c'))];
   begin
      Assert (Encode (Data) = "rfc", "graphic ASCII passes through");
   end Test_Passthrough;

   --  XTEXT-002: bytes needing escaping encode as "+HH" (space, '+', '=', NUL,
   --  0xFF).
   procedure Test_Escapes (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Encode ([Octet (Character'Pos (' '))]) = "+20", "space -> +20");
      Assert (Encode ([Octet (Character'Pos ('+'))]) = "+2B", "'+' -> +2B");
      Assert (Encode ([Octet (Character'Pos ('='))]) = "+3D", "'=' -> +3D");
      Assert (Encode ([Octet (0)]) = "+00", "NUL -> +00");
      Assert (Encode ([Octet (255)]) = "+FF", "0xFF -> +FF");
   end Test_Escapes;

   --  XTEXT-003: encode then decode round-trips every possible octet value.
   procedure Test_Round_Trip (T : in out Fixture) is
      pragma Unreferenced (T);
      Data    : constant Octet_Array := All_Octets;
      Encoded : constant String := Encode (Data);
   begin
      Assert (Is_Xtext (Encoded), "encoder output is valid xtext");
      Assert (Decoded_Length (Encoded) = Data'Length, "decoded length matches");
      Assert (Decode (Encoded) = Data, "round-trip is byte-exact");
   end Test_Round_Trip;

   --  XTEXT-004: a known ORCPT-style vector decodes byte-exactly.
   procedure Test_Known_Vector (T : in out Fixture) is
      pragma Unreferenced (T);
      --  "rfc822;a b" with the space escaped as +20.
      Vector : constant String := "rfc822;a+20b";
   begin
      Assert (Is_Xtext (Vector), "vector is valid xtext");
      declare
         Bytes : constant Octet_Array := Decode (Vector);
         Text  : String (1 .. Bytes'Length);
      begin
         for I in Bytes'Range loop
            Text (I) := Character'Val (Natural (Bytes (I)));
         end loop;
         Assert (Text = "rfc822;a b", "vector decodes to the raw ORCPT");
      end;
   end Test_Known_Vector;

   --  XTEXT-005: malformed xtext is rejected (bad hex, truncated escape, bare
   --  '=', control byte).
   procedure Test_Rejects (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (not Is_Xtext ("+2"), "truncated escape rejected");
      Assert (not Is_Xtext ("+2g"), "non-hex digit rejected");
      Assert (not Is_Xtext ("+2b"), "lower-case hex rejected");
      Assert (not Is_Xtext ("a=b"), "bare '=' rejected");
      Assert (not Is_Xtext ("a b"), "bare space rejected");
   end Test_Rejects;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("XTEXT-001: passthrough", Test_Passthrough'Access));
      Suite.Add_Test
        (Caller.Create ("XTEXT-002: +HH escapes", Test_Escapes'Access));
      Suite.Add_Test
        (Caller.Create ("XTEXT-003: full round-trip", Test_Round_Trip'Access));
      Suite.Add_Test
        (Caller.Create ("XTEXT-004: known vector", Test_Known_Vector'Access));
      Suite.Add_Test
        (Caller.Create ("XTEXT-005: rejects malformed", Test_Rejects'Access));
   end Add_Tests;

end Xtext_Tests;
