with Smtplib.Internal.Codecs.Base64;

package body Smtplib.Internal.Codecs.Encoded_Words with SPARK_Mode => Off is

   package B64 renames Smtplib.Internal.Codecs.Base64;

   Prefix_Q : constant String := "=?UTF-8?Q?";
   Prefix_B : constant String := "=?UTF-8?B?";
   Suffix   : constant String := "?=";

   --  Delimiter overhead: prefix (10) plus suffix (2).
   Overhead : constant := 12;

   --  Encoded content budget per word so a word never exceeds Max_Word_Length.
   Content_Budget : constant := Max_Word_Length - Overhead;   --  63

   Question : constant Smtplib.Octet := 63;   --  '?'
   Equals   : constant Smtplib.Octet := 61;   --  '='
   Under    : constant Smtplib.Octet := 95;   --  '_'
   Space    : constant Smtplib.Octet := 32;

   --  Whether a byte passes through Q-encoding literally (RFC 2047: printable
   --  ASCII other than '?', '=', '_', with space handled separately as '_').
   function Q_Passes (B : Smtplib.Octet) return Boolean is
     (B in 33 .. 126 and then B /= Question and then B /= Equals and then B /= Under);

   --  The byte length of the UTF-8 character starting at Text (I). A truncated
   --  or stray sequence is treated as one byte so scanning always advances.
   function UTF8_Length (Text : String; I : Positive) return Positive is
      B : constant Smtplib.Octet := Smtplib.Octet (Character'Pos (Text (I)));
   begin
      if B < 16#80# then
         return 1;
      elsif B >= 16#F0# then
         return (if I + 3 <= Text'Last then 4 else 1);
      elsif B >= 16#E0# then
         return (if I + 2 <= Text'Last then 3 else 1);
      elsif B >= 16#C0# then
         return (if I + 1 <= Text'Last then 2 else 1);
      else
         return 1;
      end if;
   end UTF8_Length;

   --  The Q-encoding of one character's bytes, Text (First .. Last).
   function Q_Chunk (Text : String; First, Last : Integer) return String is
      Result : String (1 .. 3 * (Last - First + 1));
      O      : Natural := 0;

      procedure Put (C : Character) is
      begin
         O := O + 1;
         Result (O) := C;
      end Put;
   begin
      for I in First .. Last loop
         declare
            B : constant Smtplib.Octet := Smtplib.Octet (Character'Pos (Text (I)));
         begin
            if B = Space then
               Put ('_');
            elsif Q_Passes (B) then
               Put (Text (I));
            else
               Put ('=');
               Put (Hex_Digits (B / 16));
               Put (Hex_Digits (B mod 16));
            end if;
         end;
      end loop;
      return Result (1 .. O);
   end Q_Chunk;

   -----------------------
   -- Chosen_Encoding --
   -----------------------

   function Q_Content_Length (Text : String) return Natural is
      N : Natural := 0;
   begin
      for I in Text'Range loop
         declare
            B : constant Smtplib.Octet := Smtplib.Octet (Character'Pos (Text (I)));
         begin
            if B = Space or else Q_Passes (B) then
               N := N + 1;
            else
               N := N + 3;
            end if;
         end;
      end loop;
      return N;
   end Q_Content_Length;

   function B_Content_Length (Text : String) return Natural is
     (Text'Length / 3 * 4 + (if Text'Length mod 3 = 0 then 0 else 4));

   function Chosen_Encoding (Text : String) return Encoding_Choice is
     (if B_Content_Length (Text) < Q_Content_Length (Text)
      then B_Encoding else Q_Encoding);

   ------------
   -- Encode --
   ------------

   function Encode (Text : String) return Word_List is
      Result : Word_List;

      procedure Add_Word (Content : String; Prefix : String) is
      begin
         if Result.Count < Max_Words then
            Result.Count := Result.Count + 1;
            Result.Items (Result.Count) :=
              Word_Storage.Of_String (Prefix & Content & Suffix);
         end if;
      end Add_Word;
   begin
      if Text'Length = 0 then
         return Result;
      end if;

      if Chosen_Encoding (Text) = Q_Encoding then
         declare
            Buf : String (1 .. Content_Budget + 3) := [others => ' '];
            Len : Natural := 0;
            I   : Integer := Text'First;
         begin
            while I <= Text'Last loop
               declare
                  CL    : constant Positive := UTF8_Length (Text, I);
                  Chunk : constant String := Q_Chunk (Text, I, I + CL - 1);
               begin
                  if Len + Chunk'Length > Content_Budget then
                     Add_Word (Buf (1 .. Len), Prefix_Q);
                     Len := 0;
                  end if;
                  Buf (Len + 1 .. Len + Chunk'Length) := Chunk;
                  Len := Len + Chunk'Length;
                  I := I + CL;
               end;
            end loop;
            if Len > 0 then
               Add_Word (Buf (1 .. Len), Prefix_Q);
            end if;
         end;
      else
         declare
            --  Whole base64 quanta that fit in the content budget: 15 * 3 = 45.
            Max_Bytes : constant := Content_Budget / 4 * 3;
            Bytes     : Smtplib.Octet_Array (1 .. Max_Bytes + 4);
            Len       : Natural := 0;
            I         : Integer := Text'First;

            procedure Flush is
            begin
               if Len > 0 then
                  Add_Word (B64.Encode (Bytes (1 .. Len)), Prefix_B);
                  Len := 0;
               end if;
            end Flush;
         begin
            while I <= Text'Last loop
               declare
                  CL : constant Positive := UTF8_Length (Text, I);
               begin
                  if Len + CL > Max_Bytes then
                     Flush;
                  end if;
                  for K in 0 .. CL - 1 loop
                     Bytes (Len + 1 + K) :=
                       Smtplib.Octet (Character'Pos (Text (I + K)));
                  end loop;
                  Len := Len + CL;
                  I := I + CL;
               end;
            end loop;
            Flush;
         end;
      end if;

      return Result;
   end Encode;

end Smtplib.Internal.Codecs.Encoded_Words;
