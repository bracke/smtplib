package body Smtplib.Internal.Codecs.Base64 with SPARK_Mode => On is

   --  The canonical base64 alphabet, indexed by 6-bit value.
   Alphabet : constant array (Smtplib.Octet range 0 .. 63) of Character :=
     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

   --  Marker returned by Sextet for a character outside the alphabet.
   Invalid : constant Smtplib.Octet := 64;

   --  The 6-bit value of a base64 character, or Invalid.
   function Sextet (C : Character) return Smtplib.Octet is
     (case C is
         when 'A' .. 'Z' => Smtplib.Octet (Character'Pos (C) - Character'Pos ('A')),
         when 'a' .. 'z' => Smtplib.Octet (Character'Pos (C) - Character'Pos ('a') + 26),
         when '0' .. '9' => Smtplib.Octet (Character'Pos (C) - Character'Pos ('0') + 52),
         when '+'        => 62,
         when '/'        => 63,
         when others     => Invalid);

   --  Whether C is ignorable whitespace in lenient decoding.
   function Is_Space (C : Character) return Boolean is
     (C = ' ' or else C = Character'Val (9)
      or else C = CR_Char or else C = LF_Char);

   -----------------
   -- New_Encoder --
   -----------------

   function New_Encoder return Encoder_State is
     ((B0 => 0, B1 => 0, Pending => 0));

   -------------------
   -- Update_Encode --
   -------------------

   procedure Update_Encode
     (State  : in out Encoder_State;
      Input  : Smtplib.Octet_Array;
      Output : out String;
      Last   : out Natural)
   is
      O : Natural := Output'First - 1;
      P : Natural := State.Pending;
      A : Smtplib.Octet := State.B0;
      B : Smtplib.Octet := State.B1;

      procedure Emit (Ch : Character) is
      begin
         O := O + 1;
         Output (O) := Ch;
      end Emit;
   begin
      for X of Input loop
         if P = 0 then
            A := X;
            P := 1;
         elsif P = 1 then
            B := X;
            P := 2;
         else
            Emit (Alphabet (A / 4));
            Emit (Alphabet ((A mod 4) * 16 + B / 16));
            Emit (Alphabet ((B mod 16) * 4 + X / 64));
            Emit (Alphabet (X mod 64));
            P := 0;
         end if;
      end loop;
      State.B0 := A;
      State.B1 := B;
      State.Pending := P;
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
      O : Natural := Output'First - 1;
      A : constant Smtplib.Octet := State.B0;
      B : constant Smtplib.Octet := State.B1;

      procedure Emit (Ch : Character) is
      begin
         O := O + 1;
         Output (O) := Ch;
      end Emit;
   begin
      case State.Pending is
         when 1 =>
            Emit (Alphabet (A / 4));
            Emit (Alphabet ((A mod 4) * 16));
            Emit ('=');
            Emit ('=');
         when 2 =>
            Emit (Alphabet (A / 4));
            Emit (Alphabet ((A mod 4) * 16 + B / 16));
            Emit (Alphabet ((B mod 16) * 4));
            Emit ('=');
         when others =>
            null;
      end case;
      State.Pending := 0;
      Last := O;
   end Finish_Encode;

   ------------
   -- Encode --
   ------------

   function Encode (Data : Smtplib.Octet_Array) return String is
      Result : String (1 .. Encoded_Length (Data'Length));
      St     : Encoder_State := New_Encoder;
      L1     : Natural;
   begin
      Update_Encode (St, Data, Result, L1);
      declare
         L2 : Natural;
      begin
         Finish_Encode (St, Result (L1 + 1 .. Result'Last), L2);
      end;
      return Result;
   end Encode;

   -----------------
   -- New_Decoder --
   -----------------

   function New_Decoder (Lenient : Boolean := False) return Decoder_State is
      S : Decoder_State;
   begin
      S.Lenient := Lenient;
      return S;
   end New_Decoder;

   -------------------------
   -- Update_Output_Bound --
   -------------------------

   function Update_Output_Bound
     (State : Decoder_State; Input_Length : Natural) return Natural
   is
      pragma Unreferenced (State);
   begin
      --  The carried characters add at most one more quantum (3 octets).
      return (Input_Length / 4 + 1) * 3;
   end Update_Output_Bound;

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
         elsif C = '=' then
            if State.Done then
               State.Failed := True;
            elsif State.Count = 2 then
               if State.Pads = 0 then
                  State.Pads := 1;
               elsif State.Pads = 1 then
                  Emit (State.V0 * 4 + State.V1 / 16);
                  State.Done := True;
                  State.Count := 0;
                  State.Pads := 0;
               else
                  State.Failed := True;
               end if;
            elsif State.Count = 3 then
               Emit (State.V0 * 4 + State.V1 / 16);
               Emit ((State.V1 mod 16) * 16 + State.V2 / 4);
               State.Done := True;
               State.Count := 0;
               State.Pads := 0;
            else
               State.Failed := True;
            end if;
         elsif Is_Space (C) then
            if not State.Lenient then
               State.Failed := True;
            end if;
         else
            declare
               V : constant Smtplib.Octet := Sextet (C);
            begin
               if V = Invalid or else State.Done or else State.Pads > 0 then
                  State.Failed := True;
               else
                  case State.Count is
                     when 0 =>
                        State.V0 := V;
                        State.Count := 1;
                     when 1 =>
                        State.V1 := V;
                        State.Count := 2;
                     when 2 =>
                        State.V2 := V;
                        State.Count := 3;
                     when others =>
                        Emit (State.V0 * 4 + State.V1 / 16);
                        Emit ((State.V1 mod 16) * 16 + State.V2 / 4);
                        Emit ((State.V2 mod 4) * 64 + V);
                        State.Count := 0;
                  end case;
               end if;
            end;
         end if;
      end loop;
      Last := O;
   end Update_Decode;

   -------------------
   -- Finish_Decode --
   -------------------

   procedure Finish_Decode (State : in out Decoder_State; Valid : out Boolean) is
   begin
      Valid := (not State.Failed) and then State.Count = 0 and then State.Pads = 0;
      State.Done := True;
   end Finish_Decode;

   --------------
   -- Is_Valid --
   --------------

   function Is_Valid (Text : String; Lenient : Boolean := False) return Boolean is
      Count : Natural := 0;   --  base64 characters in the current quantum
      Pads  : Natural := 0;
      Done  : Boolean := False;
   begin
      for C of Text loop
         if C = '=' then
            if Done then
               return False;
            elsif Count = 2 then
               if Pads = 0 then
                  Pads := 1;
               elsif Pads = 1 then
                  Done := True;
                  Count := 0;
                  Pads := 0;
               else
                  return False;
               end if;
            elsif Count = 3 then
               Done := True;
               Count := 0;
               Pads := 0;
            else
               return False;
            end if;
         elsif Is_Space (C) then
            if not Lenient then
               return False;
            end if;
         else
            if Sextet (C) = Invalid or else Done or else Pads > 0 then
               return False;
            end if;
            if Count = 3 then
               Count := 0;
            else
               Count := Count + 1;
            end if;
         end if;
      end loop;
      return Count = 0 and then Pads = 0;
   end Is_Valid;

   --------------------
   -- Decoded_Length --
   --------------------

   function Decoded_Length
     (Text : String; Lenient : Boolean := False) return Natural
   is
      pragma Unreferenced (Lenient);
      N : Natural := 0;   --  significant characters (alphabet plus padding)
      P : Natural := 0;   --  padding characters
   begin
      for C of Text loop
         if C = '=' then
            N := N + 1;
            P := P + 1;
         elsif not Is_Space (C) then
            N := N + 1;
         end if;
      end loop;
      --  The precondition guarantees N is a multiple of four and P in 0 .. 2.
      return N / 4 * 3 - P;
   end Decoded_Length;

   ------------
   -- Decode --
   ------------

   function Decode
     (Text : String; Lenient : Boolean := False) return Smtplib.Octet_Array
   is
      Result : Smtplib.Octet_Array (1 .. Decoded_Length (Text, Lenient));
      St     : Decoder_State := New_Decoder (Lenient);
      L      : Natural;
   begin
      Update_Decode (St, Text, Result, L);
      return Result;
   end Decode;

end Smtplib.Internal.Codecs.Base64;
