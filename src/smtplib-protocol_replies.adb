package body Smtplib.Protocol_Replies is

   package Err renames Smtplib.Errors;
   package Res renames Smtplib.Results;

   use type Smtplib.Limits.Limit_Value;

   CR : constant Smtplib.Octet := 13;
   LF : constant Smtplib.Octet := 10;

   ---------------------------------------------------------------------------
   --  Pure classification and scanning helpers (SPARK-amenable)
   ---------------------------------------------------------------------------

   --  Whether an octet is an ASCII decimal digit.
   function Is_Digit (B : Smtplib.Octet) return Boolean is
     (B in 48 .. 57)
     with SPARK_Mode => On;

   --  The value 0 .. 9 of an ASCII decimal digit octet.
   function Digit_Value (B : Smtplib.Octet) return Natural is
     (Natural (B) - 48)
     with SPARK_Mode => On, Pre => Is_Digit (B);

   --------------
   -- Classify --
   --------------

   function Classify (Code : Reply_Code) return Reply_Class is
     (case Code / 100 is
         when 2      => Positive_Completion,
         when 3      => Positive_Intermediate,
         when 4      => Transient_Negative,
         when 5      => Permanent_Negative,
         when others => Nonstandard);

   ---------------------
   -- Parse_Enhanced --
   ---------------------

   --  Scan the leading "class.subject.detail" token of a line's text octets.
   --  Found is set only when the grammar matches, the token is terminated by a
   --  space or the end of the text, the class is one of 2/4/5, and the class
   --  digit equals the reply code's first digit. On any deviation Found is
   --  False and the leading token is treated as ordinary text. This function
   --  never fails on the absence of an enhanced status.
   procedure Parse_Enhanced
     (Text  : Smtplib.Octet_Array;
      Code  : Reply_Code;
      Found : out Boolean;
      Cls   : out Natural;
      Subj  : out Natural;
      Det   : out Natural)
     with SPARK_Mode => On,
          --  The scanned text is a bounded reply-line slice, never occupying the
          --  very top of the index range; this lets the position advance I + 1.
          Pre => Text'Last < Integer'Last
   is
      I : Integer := Text'First;

      procedure Read_Number
        (Max_Digits : Positive; Ok : out Boolean; Value : out Natural)
        --  At most three digits are read, so the accumulator stays <= 999 and
        --  the * 10 accumulation cannot overflow. The scan position I advances
        --  only within the text, so it stays in Text'First .. Text'Last + 1.
        with Pre  => Max_Digits <= 3 and then Text'Last < Integer'Last
                     and then I >= Text'First and then I <= Text'Last + 1,
             Post => I >= Text'First and then I <= Text'Last + 1
      is
         N     : Natural := 0;
         Count : Natural := 0;
      begin
         while I <= Text'Last and then Count < Max_Digits
           and then Is_Digit (Text (I))
         loop
            N := N * 10 + Digit_Value (Text (I));
            I := I + 1;
            Count := Count + 1;
            pragma Loop_Invariant (I >= Text'First and then I <= Text'Last + 1);
            pragma Loop_Invariant (Count <= Max_Digits);
            pragma Loop_Invariant (N < 10 ** Count);
         end loop;
         Ok := Count > 0;
         Value := N;
      end Read_Number;

      Ok : Boolean;
   begin
      Found := False;
      Cls := 0;
      Subj := 0;
      Det := 0;

      --  Class: exactly one digit.
      if I > Text'Last or else not Is_Digit (Text (I)) then
         return;
      end if;
      Cls := Digit_Value (Text (I));
      I := I + 1;

      --  '.'
      if I > Text'Last or else Text (I) /= 46 then
         return;
      end if;
      I := I + 1;

      --  Subject: 1 .. 3 digits.
      Read_Number (3, Ok, Subj);
      if not Ok then
         return;
      end if;

      --  '.'
      if I > Text'Last or else Text (I) /= 46 then
         return;
      end if;
      I := I + 1;

      --  Detail: 1 .. 3 digits.
      Read_Number (3, Ok, Det);
      if not Ok then
         return;
      end if;

      --  Terminated by a space or the end of the text.
      if I <= Text'Last and then Text (I) /= 32 then
         return;
      end if;

      --  Class must be 2/4/5 and agree with the reply code's class.
      if Cls not in 2 | 4 | 5 or else Cls /= Code / 100 then
         return;
      end if;

      Found := True;
   end Parse_Enhanced;

   ---------------------------------------------------------------------------
   --  Octet/String rendering
   ---------------------------------------------------------------------------

   function To_String (Buf : Smtplib.Octet_Array) return String is
      R : String (1 .. Buf'Length);
      K : Natural := 0;
   begin
      for B of Buf loop
         K := K + 1;
         R (K) := Character'Val (Natural (B));
      end loop;
      return R;
   end To_String;

   -----------
   -- Image --
   -----------

   function Image (Status : Enhanced_Status) return String is
      --  Ada's 'Image prefixes a space for the sign; strip it.
      function N (V : Natural) return String is
         S : constant String := Natural'Image (V);
      begin
         return S (S'First + 1 .. S'Last);
      end N;
   begin
      return N (Status.Cls) & "." & N (Status.Subject) & "." & N (Status.Detail);
   end Image;

   ----------
   -- Line --
   ----------

   function Line (R : Reply; Index : Positive) return String is
      S : constant Line_Slice := R.Slices (Index);
   begin
      if S.Last < S.First then
         return "";
      end if;
      return To_String (R.Raw (S.First .. S.Last));
   end Line;

   ----------
   -- Text --
   ----------

   function Text (R : Reply) return String is
      --  Total length: every line's text plus one LF between lines.
      Total : Natural := 0;
   begin
      for I in 1 .. R.Count loop
         declare
            S : constant Line_Slice := R.Slices (I);
         begin
            if S.Last >= S.First then
               Total := Total + (S.Last - S.First + 1);
            end if;
         end;
      end loop;
      if R.Count > 1 then
         Total := Total + (R.Count - 1);
      end if;

      declare
         Buf : String (1 .. Total);
         Cur : Natural := 0;
      begin
         for I in 1 .. R.Count loop
            if I > 1 then
               Cur := Cur + 1;
               Buf (Cur) := Character'Val (Natural (LF));
            end if;
            declare
               S : constant Line_Slice := R.Slices (I);
            begin
               if S.Last >= S.First then
                  for J in S.First .. S.Last loop
                     Cur := Cur + 1;
                     Buf (Cur) := Character'Val (Natural (R.Raw (J)));
                  end loop;
               end if;
            end;
         end loop;
         return Buf;
      end;
   end Text;

   ---------------------------------------------------------------------------
   --  Parser construction
   ---------------------------------------------------------------------------

   --  The smaller of a runtime limit and this package's compile-time ceiling.
   function Capped
     (Runtime : Smtplib.Limits.Limit_Value; Ceiling : Natural) return Natural
   is
     (if Runtime >= Smtplib.Limits.Limit_Value (Ceiling) then Ceiling
      else Natural (Runtime));

   ----------------
   -- New_Parser --
   ----------------

   function New_Parser
     (Limits : Smtplib.Limits.Resource_Limits;
      Mode   : Parse_Mode := Strict;
      Phase  : Smtplib.Errors.Operation_Phase :=
        Smtplib.Errors.Greeting_Phase) return Reply_Parser
   is
      P : Reply_Parser;
   begin
      P.Mode := Mode;
      P.Phase := Phase;
      --  Floors keep the bound arithmetic in Complete_Line free of underflow
      --  even if a caller supplies unvalidated, pathologically tiny limits.
      P.Max_Line :=
        Natural'Max (Capped (Limits.Max_Reply_Line_Length, Max_Reply_Line_Length), 3);
      P.Max_Lines := Natural'Max (Capped (Limits.Max_Reply_Line_Count, Max_Reply_Lines), 1);
      P.Max_Total :=
        Natural'Max (Capped (Limits.Max_Total_Reply_Size, Max_Raw_Reply_Size), 5);
      return P;
   end New_Parser;

   ---------------------------------------------------------------------------
   --  Parser mutation helpers
   ---------------------------------------------------------------------------

   --  Mark the parser failed with a structured error.
   procedure Fail
     (Parser     : in out Reply_Parser;
      Key        : String;
      Kind       : Err.Error_Kind;
      Incomplete : Boolean := False)
   is
   begin
      Parser.State := Broken;
      Parser.Incomplete := Incomplete;
      Parser.Err :=
        Err.Make
          (Kind        => Kind,
           Domain      => Err.Smtp_Protocol_Domain,
           Phase       => Parser.Phase,
           Message_Key => Key);
   end Fail;

   --  Note a non-fatal server anomaly.
   procedure Warn (Parser : in out Reply_Parser; Detail : String) is
   begin
      Parser.Notes :=
        Res.Append
          (Parser.Notes,
           Res.Make_Warning (Res.Nonstandard_Server_Behavior, Detail));
   end Warn;

   -------------------
   -- Complete_Line --
   -------------------

   --  Process one fully received line (its octets are in Parser.Line_Buf
   --  (1 .. Parser.Line_Len), CRLF already stripped). Validates the code, the
   --  separator, code consistency, and the bounds, stores the line text, and --
   --  on the final line -- marks the parser Ready.
   procedure Complete_Line (Parser : in out Reply_Parser) is
      L        : constant Natural := Parser.Line_Len;
      Is_First : constant Boolean := Parser.Building.Count = 0;
      New_Total : Natural;
      Code      : Reply_Code;
      Is_Final  : Boolean;
      Text_Len  : Natural;
   begin
      --  Total-size bound (line octets plus its CRLF), checked before storing.
      if L > Parser.Max_Total - 2
        or else Parser.Total > Parser.Max_Total - 2 - L
      then
         Fail (Parser, "smtplib.smtp.reply-too-large", Err.Limit_Exceeded);
         return;
      end if;
      New_Total := Parser.Total + L + 2;

      --  A line must carry at least the three-digit code.
      if L < 3
        or else not Is_Digit (Parser.Line_Buf (1))
        or else not Is_Digit (Parser.Line_Buf (2))
        or else not Is_Digit (Parser.Line_Buf (3))
      then
         Fail (Parser, "smtplib.smtp.reply-invalid-code", Err.Malformed_Input);
         return;
      end if;

      declare
         D1 : constant Natural := Digit_Value (Parser.Line_Buf (1));
         D2 : constant Natural := Digit_Value (Parser.Line_Buf (2));
         D3 : constant Natural := Digit_Value (Parser.Line_Buf (3));
         V  : constant Natural := D1 * 100 + D2 * 10 + D3;
      begin
         if V < 100 or else V > 599 then
            Fail
              (Parser, "smtplib.smtp.reply-invalid-code", Err.Malformed_Input);
            return;
         end if;
         Code := V;
      end;

      --  Separator and finality. A bare three-character line is a final line
      --  with empty text.
      if L = 3 then
         Is_Final := True;
         Text_Len := 0;
      else
         case Parser.Line_Buf (4) is
            when 32 =>   --  space
               Is_Final := True;
            when 45 =>   --  hyphen
               Is_Final := False;
            when others =>
               Fail
                 (Parser, "smtplib.smtp.reply-bad-separator",
                  Err.Malformed_Input);
               return;
         end case;
         Text_Len := L - 4;
      end if;

      --  Code consistency across lines.
      if not Parser.Have_First then
         Parser.Have_First := True;
         Parser.Expected := Code;
      elsif Code /= Parser.Expected then
         if Parser.Mode = Strict then
            Fail
              (Parser, "smtplib.smtp.reply-inconsistent-code",
               Err.Malformed_Input);
            return;
         else
            Warn (Parser, "reply-code-mismatch");
         end if;
      end if;

      --  Line-count bound.
      if Parser.Building.Count >= Parser.Max_Lines then
         Fail (Parser, "smtplib.smtp.reply-too-large", Err.Limit_Exceeded);
         return;
      end if;

      --  Raw-storage bound for the preserved text.
      if Parser.Building.Raw_Len > Max_Raw_Reply_Size - Text_Len then
         Fail (Parser, "smtplib.smtp.reply-too-large", Err.Limit_Exceeded);
         return;
      end if;

      --  Commit the accepted line.
      Parser.Total := New_Total;
      declare
         Idx   : constant Line_Index := Parser.Building.Count + 1;
         Start : constant Positive := Parser.Building.Raw_Len + 1;
      begin
         for K in 1 .. Text_Len loop
            Parser.Building.Raw (Parser.Building.Raw_Len + K) :=
              Parser.Line_Buf (4 + K);
         end loop;
         Parser.Building.Raw_Len := Parser.Building.Raw_Len + Text_Len;
         Parser.Building.Slices (Idx) :=
           (First => Start, Last => Start + Text_Len - 1);
         Parser.Building.Count := Idx;
      end;

      --  Enhanced status from the first line's text only.
      if Is_First and then Text_Len > 0 then
         declare
            Found : Boolean;
            C, S, Dt : Natural;
         begin
            Parse_Enhanced
              (Text  => Parser.Line_Buf (5 .. L),
               Code  => Code,
               Found => Found,
               Cls   => C,
               Subj  => S,
               Det   => Dt);
            if Found then
               Parser.Building.Enh :=
                 (Present => True, Cls => C, Subject => S, Detail => Dt);
            end if;
         end;
      end if;

      --  On the final line the reply is complete; the final line's code wins.
      if Is_Final then
         Parser.Building.The_Code := Code;
         Parser.Building.The_Class := Classify (Code);
         Parser.State := Ready;
      end if;
   end Complete_Line;

   -----------------
   -- Process_Byte --
   -----------------

   procedure Process_Byte (Parser : in out Reply_Parser; B : Smtplib.Octet) is
   begin
      if Parser.In_CR then
         if B = LF then
            Complete_Line (Parser);
            Parser.In_CR := False;
            Parser.Line_Len := 0;
         else
            Fail (Parser, "smtplib.smtp.reply-bare-cr", Err.Malformed_Input);
         end if;
      elsif B = CR then
         Parser.In_CR := True;
      elsif B = LF then
         Fail (Parser, "smtplib.smtp.reply-bare-lf", Err.Malformed_Input);
      elsif B = 0 then
         Fail (Parser, "smtplib.smtp.reply-invalid-control", Err.Malformed_Input);
      elsif Parser.Line_Len >= Parser.Max_Line then
         Fail (Parser, "smtplib.smtp.reply-too-large", Err.Limit_Exceeded);
      else
         Parser.Line_Len := Parser.Line_Len + 1;
         Parser.Line_Buf (Parser.Line_Len) := B;
      end if;
   end Process_Byte;

   ----------
   -- Feed --
   ----------

   procedure Feed
     (Parser   : in out Reply_Parser;
      Input    : Smtplib.Octet_Array;
      Consumed : out Natural)
   is
   begin
      Consumed := 0;
      for Idx in Input'Range loop
         Process_Byte (Parser, Input (Idx));
         Consumed := Consumed + 1;
         exit when Parser.State /= Accumulating;
      end loop;
   end Feed;

   -------------------
   -- Notify_Closed --
   -------------------

   procedure Notify_Closed (Parser : in out Reply_Parser) is
   begin
      if Parser.Line_Len > 0 or else Parser.In_CR or else Parser.Have_First then
         Fail
           (Parser, "smtplib.smtp.reply-incomplete", Err.Malformed_Input,
            Incomplete => True);
      end if;
   end Notify_Closed;

   -----------
   -- Reset --
   -----------

   procedure Reset (Parser : in out Reply_Parser) is
      Fresh : Reply;
   begin
      Parser.State := Accumulating;
      Parser.In_CR := False;
      Parser.Line_Len := 0;
      Parser.Total := 0;
      Parser.Expected := 200;
      Parser.Have_First := False;
      Parser.Building := Fresh;
      Parser.Incomplete := False;
      Parser.Notes := Res.No_Warnings;
   end Reset;

end Smtplib.Protocol_Replies;
