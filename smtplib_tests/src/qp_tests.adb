with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;

with Smtplib;
with Smtplib.Internal.Codecs.Quoted_Printable;

package body QP_Tests is

   use Smtplib;
   package QP renames Smtplib.Internal.Codecs.Quoted_Printable;

   function Bytes (S : String) return Octet_Array is
      R : Octet_Array (1 .. S'Length);
   begin
      for I in S'Range loop
         R (R'First + (I - S'First)) := Octet (Character'Pos (S (I)));
      end loop;
      return R;
   end Bytes;

   --  Streaming encode with a fixed chunk size.
   function Stream_Encode
     (Data : Octet_Array; Split : Positive; Mode : QP.Line_Mode) return String
   is
      St  : QP.Encoder_State := QP.New_Encoder (Mode);
      Acc : Unbounded_String;
      I   : Integer := Data'First;
   begin
      while I <= Data'Last loop
         declare
            Hi   : constant Integer := Integer'Min (I + Split - 1, Data'Last);
            Buf  : String (1 .. QP.Encode_Upper_Bound (Hi - I + 1));
            Last : Natural;
         begin
            QP.Update_Encode (St, Data (I .. Hi), Buf, Last);
            Append (Acc, Buf (1 .. Last));
            I := Hi + 1;
         end;
      end loop;
      declare
         Buf  : String (1 .. 8);
         Last : Natural;
      begin
         QP.Finish_Encode (St, Buf, Last);
         Append (Acc, Buf (1 .. Last));
      end;
      return To_String (Acc);
   end Stream_Encode;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   --  MIME-QP-001: required byte escaping and mode handling.
   procedure Test_Vectors (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (QP.Encode (Bytes ("")) = "", "empty -> empty");
      Assert (QP.Encode (Bytes ("Hello")) = "Hello", "printable pass-through");
      Assert (QP.Encode (Bytes ("a=b")) = "a=3Db", "'=' -> =3D");
      Assert (QP.Encode ([Octet (16#E9#)]) = "=E9", "8-bit -> =E9");
      Assert (QP.Encode ([Octet (0)]) = "=00", "NUL -> =00");
      Assert (QP.Encode (Bytes ("a" & ASCII.CR & ASCII.LF & "b")) = "a" & CRLF & "b",
              "text mode: CRLF is a hard break");
      Assert (QP.Encode (Bytes ("a" & ASCII.CR & ASCII.LF & "b"), QP.Binary_Mode)
              = "a=0D=0Ab", "binary mode: CR/LF escaped");
      Assert (QP.Encode (Bytes ("a" & ASCII.LF & "b")) = "a" & CRLF & "b",
              "text mode: bare LF canonicalized to CRLF");
   end Test_Vectors;

   --  MIME-QP-002: trailing whitespace must be encoded.
   procedure Test_Trailing_WS (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (QP.Encode (Bytes ("ab " & ASCII.CR & ASCII.LF)) = "ab=20" & CRLF,
              "trailing space before hard break -> =20");
      Assert (QP.Encode (Bytes ("ab ")) = "ab=20", "trailing space at EOF -> =20");
      Assert (QP.Encode (Bytes ("ab" & ASCII.HT)) = "ab=09", "trailing tab -> =09");
      Assert (QP.Encode (Bytes ("a b c")) = "a b c", "interior spaces pass through");
   end Test_Trailing_WS;

   --  MIME-QP-003: soft breaks keep every line at most 76 chars.
   procedure Test_Soft_Break (T : in out Fixture) is
      pragma Unreferenced (T);
      Data : constant Octet_Array (1 .. 200) :=
        [others => Octet (Character'Pos ('a'))];
   begin
      declare
         Enc : constant String := QP.Encode (Data);
      begin
         Assert (QP.Longest_Line (Enc) <= QP.Max_Line, "no line exceeds 76");
         Assert (QP.Is_Valid (Enc), "soft-broken output is valid QP");
         Assert (QP.Decode (Enc) = Data, "soft breaks round-trip away");
      end;
   end Test_Soft_Break;

   --  MIME-QP-004: binary-mode round-trips every octet value byte-exactly.
   procedure Test_Round_Trip (T : in out Fixture) is
      pragma Unreferenced (T);
      Data : Octet_Array (1 .. 256);
   begin
      for I in Data'Range loop
         Data (I) := Octet (I - 1);
      end loop;
      declare
         Enc : constant String := QP.Encode (Data, QP.Binary_Mode);
      begin
         Assert (QP.Longest_Line (Enc) <= QP.Max_Line, "binary encode line bound");
         Assert (QP.Is_Valid (Enc), "valid QP");
         Assert (QP.Decode (Enc) = Data, "binary round-trip byte-exact");
      end;
   end Test_Round_Trip;

   --  MIME-QP-005: streaming encode equals one-shot for every chunk split.
   procedure Test_Stream (T : in out Fixture) is
      pragma Unreferenced (T);
      Data : Octet_Array (1 .. 90);
   begin
      for I in Data'Range loop
         Data (I) := Octet ((I * 11 + 2) mod 256);
      end loop;
      for Mode in QP.Line_Mode loop
         declare
            Ref : constant String := QP.Encode (Data, Mode);
         begin
            for Split in 1 .. Data'Length loop
               Assert (Stream_Encode (Data, Split, Mode) = Ref,
                       "stream split" & Integer'Image (Split)
                       & " mode " & QP.Line_Mode'Image (Mode));
            end loop;
         end;
      end loop;
   end Test_Stream;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("MIME-QP-001: byte escaping", Test_Vectors'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-QP-002: trailing whitespace",
         Test_Trailing_WS'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-QP-003: soft break at 76", Test_Soft_Break'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-QP-004: binary round-trip", Test_Round_Trip'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-QP-005: streaming splits", Test_Stream'Access));
   end Add_Tests;

end QP_Tests;
