package body Smtplib.Xtext is

   Hex_Digits : constant array (Octet range 0 .. 15) of Character :=
     "0123456789ABCDEF";

   --  Whether a character is a graphic US-ASCII "xchar" that stands for itself
   --  (33 .. 126, excluding '+' and '=').
   function Is_Xchar (C : Character) return Boolean is
      P : constant Natural := Character'Pos (C);
   begin
      return P in 33 .. 126 and then C /= '+' and then C /= '=';
   end Is_Xchar;

   --  Whether a character is an upper-case hexadecimal digit.
   function Is_Upper_Hex (C : Character) return Boolean is
     (C in '0' .. '9' or else C in 'A' .. 'F');

   --  The value of an upper-case hexadecimal digit (caller guarantees validity).
   function Hex_Value (C : Character) return Octet is
     (case C is
         when '0' .. '9' => Octet (Character'Pos (C) - Character'Pos ('0')),
         when others     => Octet (Character'Pos (C) - Character'Pos ('A') + 10));

   ------------
   -- Encode --
   ------------

   function Encode (Data : Smtplib.Octet_Array) return String is
      --  Each octet costs one character (xchar) or three ("+HH").
      Needed : Natural := 0;
   begin
      for B of Data loop
         if B in 33 .. 126
           and then B /= Character'Pos ('+')
           and then B /= Character'Pos ('=')
         then
            Needed := Needed + 1;
         else
            Needed := Needed + 3;
         end if;
      end loop;

      declare
         Result : String (1 .. Needed);
         Cursor : Natural := 0;
      begin
         for B of Data loop
            if B in 33 .. 126
              and then B /= Character'Pos ('+')
              and then B /= Character'Pos ('=')
            then
               Cursor := Cursor + 1;
               Result (Cursor) := Character'Val (Natural (B));
            else
               Result (Cursor + 1) := '+';
               Result (Cursor + 2) := Hex_Digits (B / 16);
               Result (Cursor + 3) := Hex_Digits (B mod 16);
               Cursor := Cursor + 3;
            end if;
         end loop;
         return Result;
      end;
   end Encode;

   --------------
   -- Is_Xtext --
   --------------

   function Is_Xtext (Text : String) return Boolean is
      I : Integer := Text'First;
   begin
      while I <= Text'Last loop
         if Text (I) = '+' then
            if I + 2 > Text'Last
              or else not Is_Upper_Hex (Text (I + 1))
              or else not Is_Upper_Hex (Text (I + 2))
            then
               return False;
            end if;
            I := I + 3;
         elsif Is_Xchar (Text (I)) then
            I := I + 1;
         else
            return False;
         end if;
      end loop;
      return True;
   end Is_Xtext;

   --------------------
   -- Decoded_Length --
   --------------------

   function Decoded_Length (Text : String) return Natural is
      Count : Natural := 0;
      I     : Integer := Text'First;
   begin
      while I <= Text'Last loop
         if Text (I) = '+' then
            I := I + 3;
         else
            I := I + 1;
         end if;
         Count := Count + 1;
      end loop;
      return Count;
   end Decoded_Length;

   ------------
   -- Decode --
   ------------

   function Decode (Text : String) return Smtplib.Octet_Array is
      Result : Smtplib.Octet_Array (1 .. Decoded_Length (Text));
      Cursor : Natural := 0;
      I      : Integer := Text'First;
   begin
      while I <= Text'Last loop
         Cursor := Cursor + 1;
         if Text (I) = '+' then
            Result (Cursor) :=
              Hex_Value (Text (I + 1)) * 16 + Hex_Value (Text (I + 2));
            I := I + 3;
         else
            Result (Cursor) := Octet (Character'Pos (Text (I)));
            I := I + 1;
         end if;
      end loop;
      return Result;
   end Decode;

end Smtplib.Xtext;
