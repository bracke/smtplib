package body Smtplib.Internal.Codecs.Quoted_Printable with SPARK_Mode => On is

   Usable : constant := 75;   --  content columns before a soft break; +'=' = 76

   Tab   : constant Smtplib.Octet := 9;
   LF_B  : constant Smtplib.Octet := 10;
   CR_B  : constant Smtplib.Octet := 13;
   Space : constant Smtplib.Octet := 32;
   Eq    : constant Smtplib.Octet := 61;

   --  The number of columns a non-whitespace octet occupies once emitted: one
   --  if it is a printable graphic other than '=', three ("=HH") otherwise.
   function Width (X : Smtplib.Octet) return Natural is
     (if X in 33 .. 126 and then X /= Eq then 1 else 3);

   ------------------
   -- Longest_Line --
   ------------------

   function Longest_Line (S : String) return Natural is
      Max : Natural := 0;
      Cur : Natural := 0;
      I   : Integer := S'First;
   begin
      while I <= S'Last loop
         if I < S'Last and then S (I) = CR_Char and then S (I + 1) = LF_Char then
            if Cur > Max then
               Max := Cur;
            end if;
            Cur := 0;
            I := I + 2;
         else
            Cur := Cur + 1;
            I := I + 1;
         end if;
      end loop;
      if Cur > Max then
         Max := Cur;
      end if;
      return Max;
   end Longest_Line;

   -----------------
   -- New_Encoder --
   -----------------

   function New_Encoder (Mode : Line_Mode := Text_Mode) return Encoder_State is
     ((Mode => Mode, Column => 0, Have_WS => False, WS => 0, Have_CR => False));

   -------------------
   -- Update_Encode --
   -------------------

   procedure Update_Encode
     (State  : in out Encoder_State;
      Input  : Smtplib.Octet_Array;
      Output : out String;
      Last   : out Natural)
   is
      O    : Natural := Output'First - 1;
      Col  : Natural := State.Column;
      HWS  : Boolean := State.Have_WS;
      WSc  : Smtplib.Octet := State.WS;
      HCR  : Boolean := State.Have_CR;
      Mode : constant Line_Mode := State.Mode;

      procedure Put (Ch : Character) is
      begin
         O := O + 1;
         Output (O) := Ch;
      end Put;

      procedure Soft_Break is
      begin
         Put ('=');
         Put (CR_Char);
         Put (LF_Char);
         Col := 0;
      end Soft_Break;

      procedure Emit_Literal (X : Smtplib.Octet) is
      begin
         Put (Character'Val (Natural (X)));
         Col := Col + 1;
      end Emit_Literal;

      procedure Emit_Escaped (X : Smtplib.Octet) is
      begin
         Put ('=');
         Put (Hex_Digits (X / 16));
         Put (Hex_Digits (X mod 16));
         Col := Col + 3;
      end Emit_Escaped;

      procedure Emit_Content (X : Smtplib.Octet) is
      begin
         if Width (X) = 1 then
            Emit_Literal (X);
         else
            Emit_Escaped (X);
         end if;
      end Emit_Content;

      --  A hard line break. Any pending whitespace is trailing and must be
      --  encoded before the CRLF.
      procedure Hard_Break is
      begin
         if HWS then
            if Col + 3 > Usable then
               Soft_Break;
            end if;
            Emit_Escaped (WSc);
            HWS := False;
         end if;
         Put (CR_Char);
         Put (LF_Char);
         Col := 0;
      end Hard_Break;

      procedure Process (X : Smtplib.Octet) is
      begin
         if Mode = Text_Mode and then X = CR_B then
            HCR := True;
         elsif Mode = Text_Mode and then X = LF_B then
            Hard_Break;
         elsif X = Space or else X = Tab then
            --  A previously pending whitespace is now interior (this one
            --  follows it), so emit it; hold the new one.
            if HWS then
               if Col + 2 > Usable then
                  Soft_Break;
               end if;
               Emit_Literal (WSc);
            end if;
            WSc := X;
            HWS := True;
         elsif HWS then
            declare
               W : constant Natural := Width (X);
            begin
               if Col + 1 + W > Usable then
                  Soft_Break;
               end if;
               Emit_Literal (WSc);
               HWS := False;
               Emit_Content (X);
            end;
         else
            declare
               W : constant Natural := Width (X);
            begin
               if Col + W > Usable then
                  Soft_Break;
               end if;
               Emit_Content (X);
            end;
         end if;
      end Process;

   begin
      for X of Input loop
         declare
            Handled : Boolean := False;
         begin
            if Mode = Text_Mode and then HCR then
               HCR := False;
               Hard_Break;
               if X = LF_B then
                  Handled := True;   --  CRLF consumed as one break
               end if;
            end if;
            if not Handled then
               Process (X);
            end if;
         end;
      end loop;

      State.Column := Col;
      State.Have_WS := HWS;
      State.WS := WSc;
      State.Have_CR := HCR;
      Last := O;
   end Update_Encode;

   -------------------
   -- Finish_Encode --
   -------------------

   procedure Finish_Encode
     (State  : in out Encoder_State;
      Output : out String;
      Last   : out Natural)
   is
      O   : Natural := Output'First - 1;
      Col : Natural := State.Column;
      HWS : Boolean := State.Have_WS;

      procedure Put (Ch : Character) is
      begin
         O := O + 1;
         Output (O) := Ch;
      end Put;

      procedure Soft_Break is
      begin
         Put ('=');
         Put (CR_Char);
         Put (LF_Char);
         Col := 0;
      end Soft_Break;

      procedure Emit_Escaped (X : Smtplib.Octet) is
      begin
         Put ('=');
         Put (Hex_Digits (X / 16));
         Put (Hex_Digits (X mod 16));
         Col := Col + 3;
      end Emit_Escaped;
   begin
      if State.Mode = Text_Mode and then State.Have_CR then
         --  A pending lone CR at end of input is a final hard line break.
         if HWS then
            if Col + 3 > Usable then
               Soft_Break;
            end if;
            Emit_Escaped (State.WS);
            HWS := False;
         end if;
         Put (CR_Char);
         Put (LF_Char);
         Col := 0;
      elsif HWS then
         if Col + 3 > Usable then
            Soft_Break;
         end if;
         Emit_Escaped (State.WS);
         HWS := False;
      end if;

      State.Column := Col;
      State.Have_WS := False;
      State.Have_CR := False;
      Last := O;
   end Finish_Encode;

   ------------
   -- Encode --
   ------------

   function Encode
     (Data : Smtplib.Octet_Array; Mode : Line_Mode := Text_Mode) return String
   is
      Buf : String (1 .. Encode_Upper_Bound (Data'Length));
      St  : Encoder_State := New_Encoder (Mode);
      L1  : Natural;
      L2  : Natural;
   begin
      Update_Encode (St, Data, Buf, L1);
      Finish_Encode (St, Buf (L1 + 1 .. Buf'Last), L2);
      return Buf (1 .. L2);
   end Encode;

   -----------------
   -- New_Decoder --
   -----------------

   function New_Decoder return Decoder_State is
     ((Stage => Normal, Hi => 0, Failed => False));

   -------------------
   -- Update_Decode --
   -------------------

   procedure Update_Decode
     (State  : in out Decoder_State;
      Input  : String;
      Output : out Smtplib.Octet_Array;
      Last   : out Natural)
   is
      O : Natural := Output'First - 1;

      procedure Emit (B : Smtplib.Octet) is
      begin
         if O < Output'Last then
            O := O + 1;
            Output (O) := B;
         else
            State.Failed := True;
         end if;
      end Emit;
   begin
      for C of Input loop
         if State.Failed then
            null;
         else
            case State.Stage is
               when Normal =>
                  if C = '=' then
                     State.Stage := After_Eq;
                  else
                     Emit (Smtplib.Octet (Character'Pos (C)));
                  end if;
               when After_Eq =>
                  if Is_Hex_Digit (C) then
                     State.Hi := Hex_Value (C);
                     State.Stage := After_Eq_Hex;
                  elsif C = CR_Char then
                     State.Stage := After_Eq_CR;
                  elsif C = LF_Char then
                     State.Stage := Normal;
                  else
                     State.Failed := True;
                  end if;
               when After_Eq_Hex =>
                  if Is_Hex_Digit (C) then
                     Emit (State.Hi * 16 + Hex_Value (C));
                     State.Stage := Normal;
                  else
                     State.Failed := True;
                  end if;
               when After_Eq_CR =>
                  if C = LF_Char then
                     State.Stage := Normal;
                  else
                     State.Failed := True;
                  end if;
            end case;
         end if;
      end loop;
      Last := O;
   end Update_Decode;

   -------------------
   -- Finish_Decode --
   -------------------

   procedure Finish_Decode (State : in out Decoder_State; Valid : out Boolean) is
   begin
      Valid := (not State.Failed) and then State.Stage = Normal;
   end Finish_Decode;

   --------------
   -- Is_Valid --
   --------------

   function Is_Valid (Text : String) return Boolean is
      Stage : Decode_Stage := Normal;
   begin
      for C of Text loop
         case Stage is
            when Normal =>
               if C = '=' then
                  Stage := After_Eq;
               end if;
            when After_Eq =>
               if Is_Hex_Digit (C) then
                  Stage := After_Eq_Hex;
               elsif C = CR_Char then
                  Stage := After_Eq_CR;
               elsif C = LF_Char then
                  Stage := Normal;
               else
                  return False;
               end if;
            when After_Eq_Hex =>
               if Is_Hex_Digit (C) then
                  Stage := Normal;
               else
                  return False;
               end if;
            when After_Eq_CR =>
               if C = LF_Char then
                  Stage := Normal;
               else
                  return False;
               end if;
         end case;
      end loop;
      return Stage = Normal;
   end Is_Valid;

   --------------------
   -- Decoded_Length --
   --------------------

   function Decoded_Length (Text : String) return Natural is
      Stage : Decode_Stage := Normal;
      N     : Natural := 0;
   begin
      for C of Text loop
         case Stage is
            when Normal =>
               if C = '=' then
                  Stage := After_Eq;
               else
                  N := N + 1;
               end if;
            when After_Eq =>
               if Is_Hex_Digit (C) then
                  Stage := After_Eq_Hex;
               elsif C = CR_Char then
                  Stage := After_Eq_CR;
               else
                  Stage := Normal;   --  bare =LF soft break: emits nothing
               end if;
            when After_Eq_Hex =>
               N := N + 1;
               Stage := Normal;
            when After_Eq_CR =>
               Stage := Normal;
         end case;
      end loop;
      return N;
   end Decoded_Length;

   ------------
   -- Decode --
   ------------

   function Decode (Text : String) return Smtplib.Octet_Array is
      Result : Smtplib.Octet_Array (1 .. Decoded_Length (Text));
      St     : Decoder_State := New_Decoder;
      L      : Natural;
   begin
      Update_Decode (St, Text, Result, L);
      return Result;
   end Decode;

end Smtplib.Internal.Codecs.Quoted_Printable;
