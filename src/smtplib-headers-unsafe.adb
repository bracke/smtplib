package body Smtplib.Headers.Unsafe is

   package Err renames Smtplib.Errors;

   ---------------------------------------------------------------------------
   --  Local character classification (ASCII, locale-independent)
   ---------------------------------------------------------------------------

   CR  : constant Character := Character'Val (13);
   LF  : constant Character := Character'Val (10);
   NUL : constant Character := Character'Val (0);

   function Is_Control (C : Character) return Boolean is
      P : constant Natural := Character'Pos (C);
   begin
      return P < 32 or else P = 127;
   end Is_Control;

   function Is_Name_Char (C : Character) return Boolean is
      P : constant Natural := Character'Pos (C);
   begin
      return P in 33 .. 126 and then C /= ':';
   end Is_Name_Char;

   function Has_Non_Ascii (S : String) return Boolean is
   begin
      for C of S loop
         if Character'Pos (C) >= 128 then
            return True;
         end if;
      end loop;
      return False;
   end Has_Non_Ascii;

   function Valid_Utf8 (S : String) return Boolean is
      I : Integer := S'First;
      function B (K : Integer) return Natural is (Character'Pos (S (K)));
   begin
      while I <= S'Last loop
         declare
            C0 : constant Natural := B (I);
         begin
            if C0 < 16#80# then
               I := I + 1;
            elsif C0 in 16#C2# .. 16#DF# then
               if I + 1 > S'Last or else B (I + 1) not in 16#80# .. 16#BF# then
                  return False;
               end if;
               I := I + 2;
            elsif C0 = 16#E0# then
               if I + 2 > S'Last
                 or else B (I + 1) not in 16#A0# .. 16#BF#
                 or else B (I + 2) not in 16#80# .. 16#BF#
               then
                  return False;
               end if;
               I := I + 3;
            elsif C0 in 16#E1# .. 16#EC# or else C0 in 16#EE# .. 16#EF# then
               if I + 2 > S'Last
                 or else B (I + 1) not in 16#80# .. 16#BF#
                 or else B (I + 2) not in 16#80# .. 16#BF#
               then
                  return False;
               end if;
               I := I + 3;
            elsif C0 = 16#ED# then
               if I + 2 > S'Last
                 or else B (I + 1) not in 16#80# .. 16#9F#
                 or else B (I + 2) not in 16#80# .. 16#BF#
               then
                  return False;
               end if;
               I := I + 3;
            elsif C0 = 16#F0# then
               if I + 3 > S'Last
                 or else B (I + 1) not in 16#90# .. 16#BF#
                 or else B (I + 2) not in 16#80# .. 16#BF#
                 or else B (I + 3) not in 16#80# .. 16#BF#
               then
                  return False;
               end if;
               I := I + 4;
            elsif C0 in 16#F1# .. 16#F3# then
               if I + 3 > S'Last
                 or else B (I + 1) not in 16#80# .. 16#BF#
                 or else B (I + 2) not in 16#80# .. 16#BF#
                 or else B (I + 3) not in 16#80# .. 16#BF#
               then
                  return False;
               end if;
               I := I + 4;
            elsif C0 = 16#F4# then
               if I + 3 > S'Last
                 or else B (I + 1) not in 16#80# .. 16#8F#
                 or else B (I + 2) not in 16#80# .. 16#BF#
                 or else B (I + 3) not in 16#80# .. 16#BF#
               then
                  return False;
               end if;
               I := I + 4;
            else
               return False;
            end if;
         end;
      end loop;
      return True;
   end Valid_Utf8;

   function Opaque_Error
     (Kind : Err.Error_Kind; Key : String) return Set_Result is
     (Ok => False,
      The_Error =>
        Err.Make
          (Kind        => Kind,
           Domain      => Err.Message_Domain,
           Phase       => Err.Preparation_Phase,
           Message_Key => Key));

   ---------------------------------------------------------------------------
   --  The opaque-field escape hatch
   ---------------------------------------------------------------------------

   function Add_Opaque_Field
     (Set : Header_Set; Field : String) return Set_Result
   is
      Cap : constant Positive :=
        (if Set.Config.Max_Semantic_Length < Max_Opaque_Storage
         then Set.Config.Max_Semantic_Length else Max_Opaque_Storage);
      Colon : Natural := 0;
   begin
      --  A whole-header block, a folded continuation, or any bare line break
      --  is caught first: no CR, LF, or NUL may appear anywhere.
      for C of Field loop
         if C = CR or else C = LF or else C = NUL then
            return
              Opaque_Error
                (Err.Malformed_Input, "smtplib.header.opaque-line-break");
         end if;
      end loop;

      if Field'Length = 0 then
         return Opaque_Error (Err.Invalid_Input, "smtplib.header.opaque-empty");
      end if;

      if Field'Length > Cap then
         return
           Opaque_Error (Err.Limit_Exceeded, "smtplib.header.opaque-too-long");
      end if;

      for C of Field loop
         if Is_Control (C) then
            return
              Opaque_Error
                (Err.Invalid_Input, "smtplib.header.opaque-control-character");
         end if;
      end loop;

      --  Exactly one field: it must carry a non-empty, well-formed name ending
      --  at the first colon.
      for I in Field'Range loop
         if Field (I) = ':' then
            Colon := I;
            exit;
         end if;
      end loop;
      if Colon = 0 or else Colon = Field'First then
         return
           Opaque_Error
             (Err.Invalid_Input, "smtplib.header.opaque-invalid-name");
      end if;
      for I in Field'First .. Colon - 1 loop
         if not Is_Name_Char (Field (I)) then
            return
              Opaque_Error
                (Err.Invalid_Input, "smtplib.header.opaque-invalid-name");
         end if;
      end loop;

      if Has_Non_Ascii (Field) and then not Valid_Utf8 (Field) then
         return
           Opaque_Error
             (Err.Malformed_Input, "smtplib.header.opaque-invalid-utf8");
      end if;

      if Set.Opaque_Count >= Max_Opaque_Fields
        or else Field_Count (Set) >= Set.Config.Max_Header_Count
      then
         return
           Opaque_Error (Err.Limit_Exceeded, "smtplib.header.too-many-headers");
      end if;

      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Opaque_Count := Set.Opaque_Count + 1;
         R.The_Value.Opaques (R.The_Value.Opaque_Count) :=
           (Content => Opaque_Store.Of_String (Field));
         R.The_Value.Restricted := True;
         R.The_Value.Choices
           (Smtplib.Unsafe.Opaque_Prevalidated_Header_Field) := True;
      end return;
   end Add_Opaque_Field;

end Smtplib.Headers.Unsafe;
