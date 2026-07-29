package body Smtplib.Internal.Codecs.Folding with SPARK_Mode => Off is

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

   ---------
   -- Add --
   ---------

   function Add (List : Token_List; Token : String) return Token_List is
      R : Token_List := List;
   begin
      if R.Overflow
        or else R.Count >= Max_Tokens
        or else R.Used + Token'Length > Max_Total_Octets
      then
         R.Overflow := True;
         return R;
      end if;
      R.Count := R.Count + 1;
      R.Spans (R.Count) := (First => R.Used + 1, Last => R.Used + Token'Length);
      if Token'Length > 0 then
         R.Buffer (R.Used + 1 .. R.Used + Token'Length) := Token;
      end if;
      R.Used := R.Used + Token'Length;
      return R;
   end Add;

   ------------------------
   -- Valid_Field_Name --
   ------------------------

   function Valid_Field_Name (Name : String) return Boolean is
   begin
      if Name'Length = 0 then
         return False;
      end if;
      for C of Name loop
         if C = ':' or else Character'Pos (C) < 33 or else Character'Pos (C) > 126
         then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Field_Name;

   ----------
   -- Fold --
   ----------

   function Fold
     (Field_Name : String;
      Tokens     : Token_List;
      Soft_Limit : Line_Limit := Default_Soft_Limit;
      Hard_Limit : Line_Limit := Hard_Limit_Max) return Fold_Result
   is
      Out_Buf : String (1 .. Max_Folded);
      Len     : Natural := 0;
      Cur     : Natural := 0;   --  length of the current physical line
      Overrun : Boolean := False;

      procedure Put (C : Character) is
      begin
         if Len < Max_Folded then
            Len := Len + 1;
            Out_Buf (Len) := C;
         else
            Overrun := True;
         end if;
      end Put;

      procedure Put_Str (S : String) is
      begin
         for C of S loop
            Put (C);
         end loop;
      end Put_Str;
   begin
      if not Valid_Field_Name (Field_Name) then
         return (Ok => False, Err => Field_Name_Invalid);
      end if;
      if Tokens.Overflow then
         return (Ok => False, Err => Token_List_Overflow);
      end if;

      Put_Str (Field_Name);
      Put (':');
      Cur := Field_Name'Length + 1;

      for I in 1 .. Tokens.Count loop
         declare
            T  : constant String :=
              Tokens.Buffer (Tokens.Spans (I).First .. Tokens.Spans (I).Last);
            TL : constant Natural := T'Length;
         begin
            if Cur + 1 + TL <= Soft_Limit then
               Put (' ');
               Put_Str (T);
               Cur := Cur + 1 + TL;
            else
               if 1 + TL > Hard_Limit then
                  return (Ok => False, Err => Unbreakable_Token);
               end if;
               Put (CR_Char);
               Put (LF_Char);
               Put (' ');
               Put_Str (T);
               Cur := 1 + TL;
            end if;
         end;
         exit when Overrun;
      end loop;

      if Overrun then
         return (Ok => False, Err => Output_Too_Large);
      end if;

      --  Guarantee, as a value rather than an exception, that no physical line
      --  exceeds the hard limit before reporting success.
      if Longest_Line (Out_Buf (1 .. Len)) > Hard_Limit then
         return (Ok => False, Err => Unbreakable_Token);
      end if;

      return R : Fold_Result (Ok => True) do
         R.Len := Len;
         R.Text (1 .. Len) := Out_Buf (1 .. Len);
      end return;
   end Fold;

end Smtplib.Internal.Codecs.Folding;
