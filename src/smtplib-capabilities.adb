package body Smtplib.Capabilities is

   package Res renames Smtplib.Results;
   package Rep renames Smtplib.Protocol_Replies;
   package Err renames Smtplib.Errors;

   use type Smtplib.Limits.Limit_Value;

   ---------------------------------------------------------------------------
   --  Pure ASCII helpers (SPARK-amenable)
   ---------------------------------------------------------------------------

   --  ASCII upper-case fold: 'a' .. 'z' map up by 32, every other octet stays.
   --  Implemented directly so it never depends on the C locale.
   function Ascii_Upper (C : Character) return Character is
     (if C in 'a' .. 'z'
      then Character'Val (Character'Pos (C) - 32)
      else C)
     with SPARK_Mode => On;

   --  ASCII case-insensitive string equality.
   function Equal_Fold (A, B : String) return Boolean
     with SPARK_Mode => On
   is
   begin
      if A'Length /= B'Length then
         return False;
      end if;
      for K in 0 .. A'Length - 1 loop
         if Ascii_Upper (A (A'First + K)) /= Ascii_Upper (B (B'First + K)) then
            return False;
         end if;
      end loop;
      return True;
   end Equal_Fold;

   ---------------
   -- Canonical --
   ---------------

   function Canonical (Keyword : Capability_Keyword) return String is
     (case Keyword is
         when Cap_Size               => "SIZE",
         when Cap_8bitmime           => "8BITMIME",
         when Cap_Smtputf8           => "SMTPUTF8",
         when Cap_Pipelining         => "PIPELINING",
         when Cap_Enhancedstatuscodes => "ENHANCEDSTATUSCODES",
         when Cap_Starttls           => "STARTTLS",
         when Cap_Auth               => "AUTH",
         when Cap_Dsn                => "DSN",
         when Cap_Chunking           => "CHUNKING",
         when Cap_Binarymime         => "BINARYMIME",
         when Cap_Requiretls         => "REQUIRETLS",
         when Cap_Help               => "HELP",
         when Cap_Vrfy               => "VRFY",
         when Cap_Expn               => "EXPN",
         when Cap_Etrn               => "ETRN");

   ---------------
   -- Recognize --
   ---------------

   --  Match a token against the known keywords, ASCII case-insensitively.
   procedure Recognize
     (Token   : String;
      Known   : out Boolean;
      Keyword : out Capability_Keyword)
     with SPARK_Mode => On
   is
   begin
      Known := False;
      Keyword := Cap_Size;
      for K in Capability_Keyword loop
         if Equal_Fold (Token, Canonical (K)) then
            Known := True;
            Keyword := K;
            return;
         end if;
      end loop;
   end Recognize;

   ---------------------------------------------------------------------------
   --  Token scanning
   ---------------------------------------------------------------------------

   --  The first whitespace-delimited token of Line and the remainder after it.
   procedure Split_First
     (Line       : String;
      Token_Last : out Integer;
      Rest_First : out Integer)
   is
      I : Integer := Line'First;
   begin
      while I <= Line'Last and then Line (I) /= ' ' loop
         I := I + 1;
      end loop;
      Token_Last := I - 1;
      while I <= Line'Last and then Line (I) = ' ' loop
         I := I + 1;
      end loop;
      Rest_First := I;
   end Split_First;

   ---------------------------------------------------------------------------
   --  Octet storage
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

   -----------------
   -- Entry_Text --
   -----------------

   function Entry_Text (Set : Capability_Set; Index : Positive) return String is
      E : constant Cap_Entry := Set.Entries (Index);
   begin
      if E.Last < E.First then
         return "";
      end if;
      return To_String (Set.Raw (E.First .. E.Last));
   end Entry_Text;

   --------------------
   -- Auth_Mechanism --
   --------------------

   function Auth_Mechanism
     (Set : Capability_Set; Index : Positive) return String is
     (Mech_Text.To_String (Set.Mechs (Index)));

   -----------------------
   -- Has_Auth_Mechanism --
   -----------------------

   function Has_Auth_Mechanism
     (Set : Capability_Set; Name : String) return Boolean is
   begin
      for I in 1 .. Set.Mech_Total loop
         if Equal_Fold (Mech_Text.To_String (Set.Mechs (I)), Name) then
            return True;
         end if;
      end loop;
      return False;
   end Has_Auth_Mechanism;

   ---------------------------------------------------------------------------
   --  Parameter parsing
   ---------------------------------------------------------------------------

   --  Parse a decimal SIZE argument. Has is True only for a non-empty run of
   --  digits with a non-zero value; a leading non-digit, an empty argument, or
   --  a zero yields Has False. Accumulation is clamped to Octet_Count'Last so a
   --  hostile huge number cannot overflow.
   procedure Parse_Size (Params : String; Has : out Boolean; Value : out Smtplib.Octet_Count)
   is
      N       : Smtplib.Octet_Count := 0;
      Digits_Seen : Natural := 0;
      Limit   : constant Smtplib.Octet_Count := Smtplib.Octet_Count'Last;
   begin
      Has := False;
      Value := 0;
      for I in Params'Range loop
         exit when Params (I) not in '0' .. '9';
         Digits_Seen := Digits_Seen + 1;
         declare
            D : constant Smtplib.Octet_Count :=
              Smtplib.Octet_Count (Character'Pos (Params (I)) - Character'Pos ('0'));
         begin
            if N > (Limit - D) / 10 then
               N := Limit;
            else
               N := N * 10 + D;
            end if;
         end;
      end loop;
      if Digits_Seen > 0 and then N > 0 then
         Has := True;
         Value := N;
      end if;
   end Parse_Size;

   ---------------------------------------------------------------------------
   --  Snapshot construction helpers
   ---------------------------------------------------------------------------

   procedure Warn
     (Notes : in out Res.Warning_List; Kind : Res.Warning_Kind; Detail : String)
   is
   begin
      Notes := Res.Append (Notes, Res.Make_Warning (Kind, Detail));
   end Warn;

   --  Append a preserved entry (verbatim line octets). Drops the entry with a
   --  warning if the entry count or the raw store would overflow.
   procedure Add_Entry
     (Set     : in out Capability_Set;
      Line    : String;
      Known   : Boolean;
      Keyword : Capability_Keyword;
      Cap     : Natural;
      Notes   : in out Res.Warning_List)
   is
   begin
      if Set.Entry_Total >= Cap then
         Warn (Notes, Res.Unknown_Capability_Ignored, "capability-count-exceeded");
         return;
      end if;
      if Set.Raw_Len > Max_Cap_Raw - Line'Length then
         Warn (Notes, Res.Unknown_Capability_Ignored, "capability-store-full");
         return;
      end if;
      declare
         Start : constant Positive := Set.Raw_Len + 1;
         K     : Natural := Set.Raw_Len;
      begin
         for C of Line loop
            K := K + 1;
            Set.Raw (K) := Smtplib.Octet (Character'Pos (C));
         end loop;
         Set.Raw_Len := K;
         Set.Entry_Total := Set.Entry_Total + 1;
         Set.Entries (Set.Entry_Total) :=
           (Known   => Known,
            Keyword => Keyword,
            First   => Start,
            Last    => Start + Line'Length - 1);
      end;
   end Add_Entry;

   --  Union the AUTH mechanisms in Params into the set, first-seen order,
   --  ASCII case-insensitive de-duplication.
   procedure Union_Mechs
     (Set    : in out Capability_Set;
      Params : String;
      Notes  : in out Res.Warning_List)
   is
      I : Integer := Params'First;
   begin
      while I <= Params'Last loop
         --  Skip separators.
         while I <= Params'Last and then Params (I) = ' ' loop
            I := I + 1;
         end loop;
         exit when I > Params'Last;
         declare
            Start : constant Integer := I;
         begin
            while I <= Params'Last and then Params (I) /= ' ' loop
               I := I + 1;
            end loop;
            declare
               Mech : constant String := Params (Start .. I - 1);
            begin
               if Mech'Length <= Max_Auth_Mech_Length
                 and then not Has_Auth_Mechanism (Set, Mech)
               then
                  if Set.Mech_Total = Max_Auth_Mechanisms then
                     Warn (Notes, Res.Unknown_Capability_Ignored,
                           "auth-mechanisms-exceeded");
                  else
                     Set.Mech_Total := Set.Mech_Total + 1;
                     Set.Mechs (Set.Mech_Total) := Mech_Text.Of_String (Mech);
                  end if;
               end if;
            end;
         end;
      end loop;
   end Union_Mechs;

   -----------
   -- Parse --
   -----------

   function Parse
     (Response   : Smtplib.Protocol_Replies.Reply;
      Limits     : Smtplib.Limits.Resource_Limits;
      Mode       : Smtplib.Protocol_Replies.Parse_Mode :=
        Smtplib.Protocol_Replies.Strict;
      Post_Tls   : Boolean := False;
      Generation : Generation_Number := 1) return Parse_Outcome
   is
      use type Rep.Parse_Mode;

      Set   : Capability_Set;
      Notes : Res.Warning_List := Res.No_Warnings;

      function Cap (Runtime : Smtplib.Limits.Limit_Value; Ceiling : Natural)
        return Natural
      is
        (if Runtime >= Smtplib.Limits.Limit_Value (Ceiling) then Ceiling
         else Natural (Runtime));

      Max_Cap_Count : constant Natural :=
        Cap (Limits.Max_Capability_Count, Max_Capabilities);
      Max_Cap_Len   : constant Natural :=
        Natural'Min
          (Cap (Limits.Max_Capability_Line_Size, Max_Capability_Line),
           Max_Capability_Line);

      Failed   : Boolean := False;
      Fail_Err : Err.Error;
   begin
      Set.The_Generation := Generation;
      Set.Post_Tls := Post_Tls;

      for I in 2 .. Rep.Line_Count (Response) loop
         exit when Failed;
         declare
            L : constant String := Rep.Line (Response, I);
         begin
            if L'Length = 0 then
               null;   --  ignore a blank continuation line
            elsif L'Length > Max_Cap_Len then
               Warn (Notes, Res.Unknown_Capability_Ignored,
                     "capability-line-too-long");
            else
               declare
                  Token_Last : Integer;
                  Rest_First : Integer;
               begin
                  Split_First (L, Token_Last, Rest_First);
                  declare
                     Token  : constant String := L (L'First .. Token_Last);
                     Params : constant String := L (Rest_First .. L'Last);
                     Known  : Boolean;
                     Kw     : Capability_Keyword;
                  begin
                     Recognize (Token, Known, Kw);

                     if not Known then
                        --  Unknown capabilities are always preserved, including
                        --  duplicates.
                        Add_Entry (Set, L, False, Cap_Size, Max_Cap_Count, Notes);

                     elsif Set.Present (Kw) then
                        --  A repeated known keyword.
                        case Kw is
                           when Cap_Auth =>
                              Union_Mechs (Set, Params, Notes);

                           when Cap_Size =>
                              declare
                                 Has_New : Boolean;
                                 New_Val : Smtplib.Octet_Count;
                              begin
                                 Parse_Size (Params, Has_New, New_Val);
                                 if Has_New and then Set.Size_Has_Value
                                   and then New_Val /= Set.Size_Value
                                 then
                                    if Mode = Rep.Strict then
                                       Failed := True;
                                       Fail_Err :=
                                         Err.Make
                                           (Kind        => Err.Conflict,
                                            Domain      => Err.Smtp_Protocol_Domain,
                                            Phase       =>
                                              Err.Capability_Negotiation_Phase,
                                            Message_Key =>
                                              "smtplib.smtp.capability-size-conflict");
                                    else
                                       Set.Size_Value :=
                                         Smtplib.Octet_Count'Min
                                           (Set.Size_Value, New_Val);
                                       Warn (Notes, Res.Nonstandard_Server_Behavior,
                                             "size-conflict-smallest");
                                    end if;
                                 elsif Has_New and then not Set.Size_Has_Value then
                                    Set.Size_Has_Value := True;
                                    Set.Size_Value := New_Val;
                                 end if;
                              end;

                           when others =>
                              Warn (Notes, Res.Nonstandard_Server_Behavior,
                                    "duplicate-capability");
                        end case;

                     else
                        --  First occurrence of a known keyword.
                        Set.Present (Kw) := True;
                        Add_Entry (Set, L, True, Kw, Max_Cap_Count, Notes);
                        if Kw = Cap_Size then
                           declare
                              Has_New : Boolean;
                              New_Val : Smtplib.Octet_Count;
                           begin
                              Parse_Size (Params, Has_New, New_Val);
                              if Has_New then
                                 Set.Size_Has_Value := True;
                                 Set.Size_Value := New_Val;
                              end if;
                           end;
                        elsif Kw = Cap_Auth then
                           Union_Mechs (Set, Params, Notes);
                        end if;
                     end if;
                  end;
               end;
            end if;
         end;
      end loop;

      if Failed then
         return (Ok => False, Notes => Notes, Err => Fail_Err);
      end if;
      return (Ok => True, Notes => Notes, Snap => Set);
   end Parse;

   --------------------
   -- After_Starttls --
   --------------------

   function After_Starttls
     (Previous : Capability_Set;
      Response : Smtplib.Protocol_Replies.Reply;
      Limits   : Smtplib.Limits.Resource_Limits;
      Mode     : Smtplib.Protocol_Replies.Parse_Mode :=
        Smtplib.Protocol_Replies.Strict) return Parse_Outcome is
     (Parse
        (Response   => Response,
         Limits     => Limits,
         Mode       => Mode,
         Post_Tls   => True,
         Generation => Next_Generation (Previous)));

end Smtplib.Capabilities;
