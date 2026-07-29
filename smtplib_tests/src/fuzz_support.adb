--  Fuzz_Support -- body.

package body Fuzz_Support is

   use type Interfaces.Unsigned_64;

   ---------------------------------------------------------------------------
   --  Generator
   ---------------------------------------------------------------------------

   function Make_Generator (Seed : Interfaces.Unsigned_64) return Generator is
      --  Never let the state be zero (xorshift is stuck at zero).
      S : constant Interfaces.Unsigned_64 :=
        (if Seed = 0 then 16#853C49E6748FEA9B# else Seed);
   begin
      return (State => S);
   end Make_Generator;

   procedure Next_U64
     (Gen : in out Generator; Value : out Interfaces.Unsigned_64)
   is
      X : Interfaces.Unsigned_64 := Gen.State;
   begin
      X := X xor Interfaces.Shift_Right (X, 12);
      X := X xor Interfaces.Shift_Left (X, 25);
      X := X xor Interfaces.Shift_Right (X, 27);
      Gen.State := X;
      Value := X * 16#2545F4914F6CDD1D#;
   end Next_U64;

   function Next_Byte (Gen : in out Generator) return Octet is
      V : Interfaces.Unsigned_64;
   begin
      Next_U64 (Gen, V);
      return Octet (Interfaces.Shift_Right (V, 33) mod 256);
   end Next_Byte;

   function Next_Range
     (Gen : in out Generator; Lo, Hi : Natural) return Natural
   is
      Span : constant Interfaces.Unsigned_64 :=
        Interfaces.Unsigned_64 (Hi - Lo) + 1;
      V    : Interfaces.Unsigned_64;
   begin
      Next_U64 (Gen, V);
      return Lo + Natural ((Interfaces.Shift_Right (V, 11)) mod Span);
   end Next_Range;

   ---------------------------------------------------------------------------
   --  Conversions
   ---------------------------------------------------------------------------

   function To_Octets (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end To_Octets;

   function To_Str (Data : Octet_Array) return String is
      Buf : String (1 .. Data'Length);
   begin
      for I in 0 .. Data'Length - 1 loop
         Buf (Buf'First + I) := Character'Val (Natural (Data (Data'First + I)));
      end loop;
      return Buf;
   end To_Str;

   function Hex (Data : Octet_Array) return String is
      Digits_Set : constant String := "0123456789abcdef";
      Buf        : String (1 .. Data'Length * 2);
      P          : Natural := 0;
   begin
      for B of Data loop
         Buf (P + 1) := Digits_Set (Natural (B / 16) + 1);
         Buf (P + 2) := Digits_Set (Natural (B mod 16) + 1);
         P := P + 2;
      end loop;
      return Buf;
   end Hex;

   ---------------------------------------------------------------------------
   --  Mutation
   ---------------------------------------------------------------------------

   --  A few boundary values worth substituting in.
   Boundary_Values : constant array (0 .. 6) of Octet :=
     [0, 9, 13, 10, 127, 128, 255];

   function Mutate
     (Input : Octet_Array; Kind : Mutation_Kind; Gen : in out Generator)
      return Octet_Array
   is
      --  Work in a normalized 1-based copy so index arithmetic is simple.
      Src : constant Octet_Array (1 .. Input'Length) := Input;
      N   : constant Natural := Src'Length;
   begin
      case Kind is
         when Bit_Flip =>
            if N = 0 then
               return Src;
            end if;
            declare
               R   : Octet_Array := Src;
               Pos : constant Natural := Next_Range (Gen, 1, N);
               Bit : constant Natural := Next_Range (Gen, 0, 7);
            begin
               R (Pos) := R (Pos) xor Octet (2 ** Bit);
               return R;
            end;

         when Byte_Insert =>
            if N >= Max_Fuzz_Len then
               return Src;
            end if;
            declare
               Pos : constant Natural := Next_Range (Gen, 1, N + 1);
               B   : constant Octet := Next_Byte (Gen);
               R   : Octet_Array (1 .. N + 1);
            begin
               R (1 .. Pos - 1) := Src (1 .. Pos - 1);
               R (Pos) := B;
               R (Pos + 1 .. N + 1) := Src (Pos .. N);
               return R;
            end;

         when Byte_Delete =>
            if N = 0 then
               return Src;
            end if;
            declare
               Pos : constant Natural := Next_Range (Gen, 1, N);
               R   : Octet_Array (1 .. N - 1);
            begin
               R (1 .. Pos - 1) := Src (1 .. Pos - 1);
               R (Pos .. N - 1) := Src (Pos + 1 .. N);
               return R;
            end;

         when Truncate =>
            if N = 0 then
               return Src;
            end if;
            declare
               Len : constant Natural := Next_Range (Gen, 0, N);
            begin
               return Src (1 .. Len);
            end;

         when Duplicate =>
            if N = 0 or else N >= Max_Fuzz_Len then
               return Src;
            end if;
            declare
               From : constant Natural := Next_Range (Gen, 1, N);
               Take : constant Natural :=
                 Next_Range (Gen, 1, Natural'Min (N - From + 1,
                                                  Max_Fuzz_Len - N));
               R    : Octet_Array (1 .. N + Take);
            begin
               R (1 .. N) := Src;
               R (N + 1 .. N + Take) := Src (From .. From + Take - 1);
               return R;
            end;

         when Length_Corrupt =>
            if N = 0 then
               return Src;
            end if;
            declare
               R   : Octet_Array := Src;
               Pos : constant Natural := Next_Range (Gen, 1, N);
            begin
               R (Pos) := Boundary_Values (Next_Range (Gen, 0, 6));
               return R;
            end;

         when Control_Inject =>
            if N >= Max_Fuzz_Len then
               return Src;
            end if;
            declare
               Pos : constant Natural := Next_Range (Gen, 1, N + 1);
               C   : constant Octet := Octet (Next_Range (Gen, 1, 31));
               R   : Octet_Array (1 .. N + 1);
            begin
               R (1 .. Pos - 1) := Src (1 .. Pos - 1);
               R (Pos) := C;
               R (Pos + 1 .. N + 1) := Src (Pos .. N);
               return R;
            end;

         when Nul_Inject =>
            if N >= Max_Fuzz_Len then
               return Src;
            end if;
            declare
               Pos : constant Natural := Next_Range (Gen, 1, N + 1);
               R   : Octet_Array (1 .. N + 1);
            begin
               R (1 .. Pos - 1) := Src (1 .. Pos - 1);
               R (Pos) := 0;
               R (Pos + 1 .. N + 1) := Src (Pos .. N);
               return R;
            end;

         when Over_Length =>
            declare
               Len  : constant Natural :=
                 Next_Range (Gen, Max_Fuzz_Len / 2, Max_Fuzz_Len);
               Fill : constant Octet := Next_Byte (Gen);
               R    : Octet_Array (1 .. Len) := [others => Fill];
            begin
               if N > 0 then
                  R (1 .. Natural'Min (N, Len)) :=
                    Src (1 .. Natural'Min (N, Len));
               end if;
               return R;
            end;

         when Boundary_Sub =>
            if N = 0 then
               return Src;
            end if;
            declare
               R   : Octet_Array := Src;
               Pos : constant Natural := Next_Range (Gen, 1, N);
            begin
               R (Pos) := Boundary_Values (Next_Range (Gen, 0, 6));
               return R;
            end;

         when Crlf_Mutate =>
            if N >= Max_Fuzz_Len then
               return Src;
            end if;
            declare
               Pos  : constant Natural := Next_Range (Gen, 1, N + 1);
               Ch   : constant Octet := (if Next_Range (Gen, 0, 1) = 0
                                         then 13 else 10);
               R    : Octet_Array (1 .. N + 1);
            begin
               R (1 .. Pos - 1) := Src (1 .. Pos - 1);
               R (Pos) := Ch;
               R (Pos + 1 .. N + 1) := Src (Pos .. N);
               return R;
            end;
      end case;
   end Mutate;

   ---------------------------------------------------------------------------
   --  Minimization
   ---------------------------------------------------------------------------

   function Minimize
     (Input : Octet_Array; Pred : Input_Predicate) return Octet_Array
   is
      --  A generously bounded working buffer (never grows).
      Work : Octet_Array (1 .. Input'Length) := Input;
      Len  : Natural := Input'Length;
      Changed : Boolean := True;
   begin
      --  If the property does not even hold for the original, do nothing.
      if not Pred (Work (1 .. Len)) then
         return Input;
      end if;
      while Changed loop
         Changed := False;
         declare
            I : Natural := 1;
         begin
            while I <= Len loop
               declare
                  Candidate : Octet_Array (1 .. Len - 1);
               begin
                  Candidate (1 .. I - 1) := Work (1 .. I - 1);
                  Candidate (I .. Len - 1) := Work (I + 1 .. Len);
                  if Pred (Candidate) then
                     Work (1 .. Len - 1) := Candidate;
                     Len := Len - 1;
                     Changed := True;
                     --  Do not advance I: the next octet shifted into place.
                  else
                     I := I + 1;
                  end if;
               end;
            end loop;
         end;
      end loop;
      return Work (1 .. Len);
   end Minimize;

end Fuzz_Support;
