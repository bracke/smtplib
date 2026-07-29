with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;

with Smtplib;
with Smtplib.Internal.Codecs.Base64;

package body Base64_Tests is

   use Smtplib;
   package B64 renames Smtplib.Internal.Codecs.Base64;

   --  Build an octet array from a Latin-1 string literal.
   function Bytes (S : String) return Octet_Array is
      R : Octet_Array (1 .. S'Length);
   begin
      for I in S'Range loop
         R (S'First + R'First - 1 + (I - S'First)) :=
           Octet (Character'Pos (S (I)));
      end loop;
      return R;
   end Bytes;

   --  Streaming encode driven with a fixed chunk size, so Split = 1 feeds the
   --  input byte by byte and Split = Data'Length feeds it as one chunk.
   function Stream_Encode (Data : Octet_Array; Split : Positive) return String is
      St  : B64.Encoder_State := B64.New_Encoder;
      Acc : Unbounded_String;
      I   : Integer := Data'First;
   begin
      while I <= Data'Last loop
         declare
            Hi   : constant Integer := Integer'Min (I + Split - 1, Data'Last);
            N    : constant Natural := B64.Update_Output_Length (St, Hi - I + 1);
            Buf  : String (1 .. N);
            Last : Natural;
         begin
            B64.Update_Encode (St, Data (I .. Hi), Buf, Last);
            Append (Acc, Buf (1 .. Last));
            I := Hi + 1;
         end;
      end loop;
      declare
         N    : constant Natural := B64.Finish_Output_Length (St);
         Buf  : String (1 .. N);
         Last : Natural;
      begin
         B64.Finish_Encode (St, Buf, Last);
         Append (Acc, Buf (1 .. Last));
      end;
      return To_String (Acc);
   end Stream_Encode;

   --  Streaming decode driven with a fixed chunk size.
   function Stream_Decode
     (Text : String; Split : Positive; Lenient : Boolean := False)
      return Octet_Array
   is
      St  : B64.Decoder_State := B64.New_Decoder (Lenient);
      Acc : Octet_Array (1 .. Text'Length);   --  decoded <= input length
      Len : Natural := 0;
      I   : Integer := Text'First;
   begin
      while I <= Text'Last loop
         declare
            Hi   : constant Integer := Integer'Min (I + Split - 1, Text'Last);
            Buf  : Octet_Array (1 .. B64.Update_Output_Bound (St, Hi - I + 1));
            Last : Natural;
         begin
            B64.Update_Decode (St, Text (I .. Hi), Buf, Last);
            for K in Buf'First .. Last loop
               Len := Len + 1;
               Acc (Len) := Buf (K);
            end loop;
            I := Hi + 1;
         end;
      end loop;
      return Acc (1 .. Len);
   end Stream_Decode;

   --  MIME-B64-001: canonical RFC 4648 test vectors.
   procedure Test_Vectors (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (B64.Encode (Bytes ("")) = "", "empty -> empty");
      Assert (B64.Encode (Bytes ("f")) = "Zg==", "f");
      Assert (B64.Encode (Bytes ("fo")) = "Zm8=", "fo");
      Assert (B64.Encode (Bytes ("foo")) = "Zm9v", "foo");
      Assert (B64.Encode (Bytes ("foob")) = "Zm9vYg==", "foob");
      Assert (B64.Encode (Bytes ("fooba")) = "Zm9vYmE=", "fooba");
      Assert (B64.Encode (Bytes ("foobar")) = "Zm9vYmFy", "foobar");
      Assert (B64.Encoded_Length (0) = 0 and then B64.Encoded_Length (1) = 4
              and then B64.Encoded_Length (3) = 4
              and then B64.Encoded_Length (4) = 8, "encoded-length formula");
   end Test_Vectors;

   --  MIME-B64-002: encode then decode round-trips every octet value.
   procedure Test_Round_Trip (T : in out Fixture) is
      pragma Unreferenced (T);
      Data : Octet_Array (1 .. 256);
   begin
      for I in Data'Range loop
         Data (I) := Octet (I - 1);
      end loop;
      declare
         Enc : constant String := B64.Encode (Data);
      begin
         Assert (B64.Is_Valid (Enc), "encoder output is valid base64");
         Assert (B64.Decoded_Length (Enc) = Data'Length, "decoded length");
         Assert (B64.Decode (Enc) = Data, "round-trip byte-exact");
      end;
   end Test_Round_Trip;

   --  MIME-B64-003: streaming encode equals one-shot for every chunk split.
   procedure Test_Stream_Encode (T : in out Fixture) is
      pragma Unreferenced (T);
      Data : Octet_Array (1 .. 40);
   begin
      for I in Data'Range loop
         Data (I) := Octet ((I * 7 + 3) mod 256);
      end loop;
      declare
         Ref : constant String := B64.Encode (Data);
      begin
         for Split in 1 .. Data'Length loop
            Assert (Stream_Encode (Data, Split) = Ref,
                    "stream encode split" & Integer'Image (Split));
         end loop;
      end;
   end Test_Stream_Encode;

   --  MIME-B64-004: decode validation (strict rejects, lenient accepts space).
   procedure Test_Validation (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (not B64.Is_Valid ("Zm9v="), "bad padding rejected");
      Assert (not B64.Is_Valid ("Zg=="  & "="), "extra padding rejected");
      Assert (not B64.Is_Valid ("Zm9*"), "non-alphabet rejected");
      Assert (not B64.Is_Valid ("Zm 9v"), "embedded space rejected (strict)");
      Assert (not B64.Is_Valid ("Zm9"), "unpadded partial quantum rejected");
      Assert (B64.Is_Valid ("Zm 9v", Lenient => True), "space accepted (lenient)");
      Assert (B64.Decode ("Zm 9v" & ASCII.CR & ASCII.LF, Lenient => True)
              = Bytes ("foo"), "lenient decode ignores whitespace");
   end Test_Validation;

   --  MIME-B64-005: streaming decode equals one-shot for every chunk split.
   procedure Test_Stream_Decode (T : in out Fixture) is
      pragma Unreferenced (T);
      Data : Octet_Array (1 .. 37);
   begin
      for I in Data'Range loop
         Data (I) := Octet ((I * 5 + 1) mod 256);
      end loop;
      declare
         Text : constant String := B64.Encode (Data);
      begin
         for Split in 1 .. Text'Length loop
            Assert (Stream_Decode (Text, Split) = Data,
                    "stream decode split" & Integer'Image (Split));
         end loop;
      end;
   end Test_Stream_Decode;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("MIME-B64-001: RFC 4648 vectors", Test_Vectors'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-B64-002: full round-trip", Test_Round_Trip'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-B64-003: streaming encode splits",
         Test_Stream_Encode'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-B64-004: decode validation", Test_Validation'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-B64-005: streaming decode splits",
         Test_Stream_Decode'Access));
   end Add_Tests;

end Base64_Tests;
