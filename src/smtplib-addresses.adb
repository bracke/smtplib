package body Smtplib.Addresses is

   package Err renames Smtplib.Errors;

   ---------------------------------------------------------------------------
   --  Low-level character classification (ASCII, locale-independent)
   ---------------------------------------------------------------------------

   --  ASCII lower-case fold: 'A' .. 'Z' map down by 32, every other octet is
   --  unchanged. Implemented directly so it never depends on the C locale.
   function Ascii_Lower (C : Character) return Character is
     (if C in 'A' .. 'Z'
      then Character'Val (Character'Pos (C) + 32)
      else C);

   function Is_Ascii_Letter (C : Character) return Boolean is
     (C in 'A' .. 'Z' or else C in 'a' .. 'z');

   function Is_Ascii_Digit (C : Character) return Boolean is
     (C in '0' .. '9');

   function Is_Hex (C : Character) return Boolean is
     (Is_Ascii_Digit (C) or else C in 'a' .. 'f' or else C in 'A' .. 'F');

   --  RFC 5322 atext: letters, digits, and a fixed set of specials.
   function Is_Atext (C : Character) return Boolean is
     (Is_Ascii_Letter (C) or else Is_Ascii_Digit (C)
      or else C in '!' | '#' | '$' | '%' | '&' | ''' | '*' | '+'
                  | '-' | '/' | '=' | '?' | '^' | '_' | '`'
                  | '{' | '|' | '}' | '~');

   --  dcontent for a general address literal: graphic ASCII except '[', '\',
   --  and ']'.
   function Is_Dcontent (C : Character) return Boolean is
      P : constant Natural := Character'Pos (C);
   begin
      return P in 33 .. 126 and then C /= '[' and then C /= '\'
        and then C /= ']';
   end Is_Dcontent;

   function Is_Control (C : Character) return Boolean is
      P : constant Natural := Character'Pos (C);
   begin
      return P < 32 or else P = 127;
   end Is_Control;

   function Has_Non_Ascii (S : String) return Boolean is
   begin
      for C of S loop
         if Character'Pos (C) >= 128 then
            return True;
         end if;
      end loop;
      return False;
   end Has_Non_Ascii;

   function Contains_Dot (S : String) return Boolean is
   begin
      for C of S loop
         if C = '.' then
            return True;
         end if;
      end loop;
      return False;
   end Contains_Dot;

   --  Whether S is well-formed UTF-8 (rejects overlong forms, surrogates, and
   --  code points above U+10FFFF).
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

   --  Position (1-based within S) of the first octet that keeps S from being a
   --  bare dot-atom, or 0 when S is a valid dot-atom. Unicode octets are
   --  accepted when Allow_Unicode is set.
   function Dot_Atom_Fault (S : String; Allow_Unicode : Boolean) return Natural is
      Prev_Dot : Boolean := True;  --  a leading dot is illegal
   begin
      if S'Length = 0 then
         return 1;
      end if;
      for I in S'Range loop
         if S (I) = '.' then
            if Prev_Dot then
               return I - S'First + 1;
            end if;
            Prev_Dot := True;
         elsif Is_Atext (S (I))
           or else (Allow_Unicode and then Character'Pos (S (I)) >= 128)
         then
            Prev_Dot := False;
         else
            return I - S'First + 1;
         end if;
      end loop;
      if Prev_Dot then  --  a trailing dot (or empty) is illegal
         return S'Length;
      end if;
      return 0;
   end Dot_Atom_Fault;

   function Dot_Atom_Safe (S : String; Allow_Unicode : Boolean) return Boolean is
     (Dot_Atom_Fault (S, Allow_Unicode) = 0);

   ---------------------------------------------------------------------------
   --  Structured faults
   ---------------------------------------------------------------------------

   function Offset_Image (N : Natural) return String is
      S : constant String := Natural'Image (N);
   begin
      return S (S'First + 1 .. S'Last);
   end Offset_Image;

   function Make_Fault
     (Kind : Err.Error_Kind; Key : String; Offset : Natural) return Err.Error is
   begin
      return Err.With_Argument
        (Err.Make
           (Kind        => Kind,
            Domain      => Err.Address_Domain,
            Phase       => Err.Preparation_Phase,
            Message_Key => Key),
         Name  => "offset",
         Value => Offset_Image (Offset));
   end Make_Fault;

   ------------------
   -- Error_Offset --
   ------------------

   function Error_Offset (E : Smtplib.Errors.Error) return Natural is
      function Parse_Nat (S : String) return Natural is
         V : Natural := 0;
      begin
         for C of S loop
            if C in '0' .. '9' then
               V := V * 10 + (Character'Pos (C) - Character'Pos ('0'));
            else
               return 0;
            end if;
         end loop;
         return V;
      end Parse_Nat;
   begin
      for I in 1 .. Err.Argument_Count (E) loop
         if Err.Argument_Name (E, I) = "offset" then
            return Parse_Nat (Err.Argument_Value (E, I));
         end if;
      end loop;
      return 0;
   end Error_Offset;

   ---------------------------------------------------------------------------
   --  Parse-result accessors (public) and constructors (local)
   ---------------------------------------------------------------------------

   function Is_Success (R : Local_Part_Result) return Boolean is (R.Ok);
   function Value (R : Local_Part_Result) return Local_Part is (R.The_Value);
   function Error (R : Local_Part_Result) return Err.Error is (R.The_Error);
   function Success (V : Local_Part) return Local_Part_Result is
     (Ok => True, The_Value => V);
   function Failure (E : Err.Error) return Local_Part_Result is
     (Ok => False, The_Error => E);

   function Is_Success (R : Domain_Result) return Boolean is (R.Ok);
   function Value (R : Domain_Result) return Domain is (R.The_Value);
   function Error (R : Domain_Result) return Err.Error is (R.The_Error);
   function Success (V : Domain) return Domain_Result is
     (Ok => True, The_Value => V);
   function Failure (E : Err.Error) return Domain_Result is
     (Ok => False, The_Error => E);

   function Is_Success (R : Address_Literal_Result) return Boolean is (R.Ok);
   function Value (R : Address_Literal_Result) return Address_Literal is
     (R.The_Value);
   function Error (R : Address_Literal_Result) return Err.Error is (R.The_Error);
   function Success (V : Address_Literal) return Address_Literal_Result is
     (Ok => True, The_Value => V);
   function Failure (E : Err.Error) return Address_Literal_Result is
     (Ok => False, The_Error => E);

   function Is_Success (R : Mailbox_Domain_Result) return Boolean is (R.Ok);
   function Value (R : Mailbox_Domain_Result) return Mailbox_Domain is
     (R.The_Value);
   function Error (R : Mailbox_Domain_Result) return Err.Error is (R.The_Error);
   function Success (V : Mailbox_Domain) return Mailbox_Domain_Result is
     (Ok => True, The_Value => V);
   function Failure (E : Err.Error) return Mailbox_Domain_Result is
     (Ok => False, The_Error => E);

   function Is_Success (R : Envelope_Mailbox_Result) return Boolean is (R.Ok);
   function Value (R : Envelope_Mailbox_Result) return Envelope_Mailbox is
     (R.The_Value);
   function Error (R : Envelope_Mailbox_Result) return Err.Error is (R.The_Error);
   function Success (V : Envelope_Mailbox) return Envelope_Mailbox_Result is
     (Ok => True, The_Value => V);
   function Failure (E : Err.Error) return Envelope_Mailbox_Result is
     (Ok => False, The_Error => E);

   function Is_Success (R : Reverse_Path_Result) return Boolean is (R.Ok);
   function Value (R : Reverse_Path_Result) return Reverse_Path is (R.The_Value);
   function Error (R : Reverse_Path_Result) return Err.Error is (R.The_Error);
   function Success (V : Reverse_Path) return Reverse_Path_Result is
     (Ok => True, The_Value => V);
   function Failure (E : Err.Error) return Reverse_Path_Result is
     (Ok => False, The_Error => E);

   function Is_Success (R : Forward_Path_Result) return Boolean is (R.Ok);
   function Value (R : Forward_Path_Result) return Forward_Path is (R.The_Value);
   function Error (R : Forward_Path_Result) return Err.Error is (R.The_Error);
   function Success (V : Forward_Path) return Forward_Path_Result is
     (Ok => True, The_Value => V);
   function Failure (E : Err.Error) return Forward_Path_Result is
     (Ok => False, The_Error => E);

   function Is_Success (R : Header_Mailbox_Result) return Boolean is (R.Ok);
   function Value (R : Header_Mailbox_Result) return Header_Mailbox is
     (R.The_Value);
   function Error (R : Header_Mailbox_Result) return Err.Error is (R.The_Error);
   function Success (V : Header_Mailbox) return Header_Mailbox_Result is
     (Ok => True, The_Value => V);
   function Failure (E : Err.Error) return Header_Mailbox_Result is
     (Ok => False, The_Error => E);

   ---------------------------------------------------------------------------
   --  Local part
   ---------------------------------------------------------------------------

   --  Serialize semantic content as a quoted string, escaping '\' and '"'.
   function Quote_Local (Semantic : String) return String is
      Extra : Natural := 0;
   begin
      for C of Semantic loop
         if C = '\' or else C = '"' then
            Extra := Extra + 1;
         end if;
      end loop;
      declare
         R : String (1 .. Semantic'Length + Extra + 2);
         P : Natural := 1;
      begin
         R (P) := '"';
         P := P + 1;
         for C of Semantic loop
            if C = '\' or else C = '"' then
               R (P) := '\';
               R (P + 1) := C;
               P := P + 2;
            else
               R (P) := C;
               P := P + 1;
            end if;
         end loop;
         R (P) := '"';
         return R;
      end;
   end Quote_Local;

   function Build_Local
     (Semantic : String; Allow_Unicode : Boolean) return Local_Part is
     (Content       => Local_Store.Of_String (Semantic),
      Needs_Quoting => not Dot_Atom_Safe (Semantic, Allow_Unicode),
      Non_Ascii     => Has_Non_Ascii (Semantic));

   ----------------------
   -- Parse_Local_Part --
   ----------------------

   function Parse_Local_Part
     (Source  : String;
      Options : Parse_Options := Default_Options) return Local_Part_Result
   is

      function Too_Long (Semantic : String) return Boolean is
        (Semantic'Length > Options.Max_Local_Octets
         or else Semantic'Length > Max_Local_Octets);
   begin
      if Source'Length = 0 then
         return Failure
           (Make_Fault (Err.Invalid_Input,
            "smtplib.address.empty-local-part", 1));
      end if;

      for I in Source'Range loop
         if Is_Control (Source (I)) then
            return Failure
              (Make_Fault (Err.Malformed_Input,
               "smtplib.address.control-character", I - Source'First + 1));
         end if;
      end loop;

      if Has_Non_Ascii (Source) then
         if not Options.Allow_Unicode then
            return Failure
              (Make_Fault (Err.Invalid_Input,
               "smtplib.address.invalid-local-part", 1));
         elsif not Valid_Utf8 (Source) then
            return Failure
              (Make_Fault (Err.Malformed_Input,
               "smtplib.address.malformed-utf8", 1));
         end if;
      end if;

      if Source (Source'First) = '"' then
         declare
            Semantic : String (1 .. Source'Length);
            Slen     : Natural := 0;
            I        : Integer := Source'First + 1;
         begin
            while I <= Source'Last loop
               if Source (I) = '\' then
                  if I = Source'Last then
                     return Failure
                       (Make_Fault (Err.Malformed_Input,
                        "smtplib.address.malformed-quoting",
                        I - Source'First + 1));
                  end if;
                  Slen := Slen + 1;
                  Semantic (Slen) := Source (I + 1);
                  I := I + 2;
               elsif Source (I) = '"' then
                  if I /= Source'Last then
                     return Failure
                       (Make_Fault (Err.Malformed_Input,
                        "smtplib.address.malformed-quoting",
                        I - Source'First + 1));
                  end if;
                  I := I + 1;
               else
                  Slen := Slen + 1;
                  Semantic (Slen) := Source (I);
                  I := I + 1;
               end if;
            end loop;

            if Source (Source'Last) /= '"' then
               return Failure
                 (Make_Fault (Err.Malformed_Input,
                  "smtplib.address.malformed-quoting", Source'Length));
            end if;
            if Slen = 0 then
               return Failure
                 (Make_Fault (Err.Invalid_Input,
                  "smtplib.address.empty-local-part", 1));
            end if;
            if Too_Long (Semantic (1 .. Slen)) then
               return Failure
                 (Make_Fault (Err.Limit_Exceeded,
                  "smtplib.address.local-part-too-long", 1));
            end if;
            return Success
              (Build_Local (Semantic (1 .. Slen), Options.Allow_Unicode));
         end;
      else
         declare
            Fault : constant Natural :=
              Dot_Atom_Fault (Source, Options.Allow_Unicode);
         begin
            if Fault /= 0 then
               return Failure
                 (Make_Fault (Err.Invalid_Input,
                  "smtplib.address.invalid-local-part", Fault));
            end if;
            if Too_Long (Source) then
               return Failure
                 (Make_Fault (Err.Limit_Exceeded,
                  "smtplib.address.local-part-too-long", 1));
            end if;
            return Success (Build_Local (Source, Options.Allow_Unicode));
         end;
      end if;
   end Parse_Local_Part;

   function Semantic (Item : Local_Part) return String is
     (Local_Store.To_String (Item.Content));

   function Requires_Quoting (Item : Local_Part) return Boolean is
     (Item.Needs_Quoting);

   function Is_Ascii (Item : Local_Part) return Boolean is
     (not Item.Non_Ascii);

   function Serialize (Item : Local_Part) return String is
      S : constant String := Local_Store.To_String (Item.Content);
   begin
      if Item.Needs_Quoting then
         return Quote_Local (S);
      else
         return S;
      end if;
   end Serialize;

   -----------------------
   -- Local_Parts_Equal --
   -----------------------

   function Local_Parts_Equal
     (Left, Right : Local_Part;
      Policy      : Local_Case_Policy) return Boolean
   is
      L : constant String := Local_Store.To_String (Left.Content);
      R : constant String := Local_Store.To_String (Right.Content);
   begin
      if L'Length /= R'Length then
         return False;
      end if;
      case Policy is
         when Case_Sensitive =>
            return L = R;
         when Ascii_Case_Insensitive =>
            for K in 0 .. L'Length - 1 loop
               if Ascii_Lower (L (L'First + K)) /= Ascii_Lower (R (R'First + K))
               then
                  return False;
               end if;
            end loop;
            return True;
      end case;
   end Local_Parts_Equal;

   ---------------------------------------------------------------------------
   --  Domain
   ---------------------------------------------------------------------------

   ------------------
   -- Parse_Domain --
   ------------------

   function Parse_Domain
     (Source  : String;
      Options : Parse_Options := Default_Options) return Domain_Result
   is

      Label_Len : Natural := 0;
      Label_Beg : Integer := Source'First;
   begin
      if Source'Length = 0 then
         return Failure
           (Make_Fault (Err.Invalid_Input, "smtplib.address.invalid-domain", 1));
      end if;
      if Source'Length > Options.Max_Domain_Octets
        or else Source'Length > Max_Domain_Octets
      then
         return Failure
           (Make_Fault (Err.Limit_Exceeded,
            "smtplib.address.domain-too-long", 1));
      end if;
      for I in Source'Range loop
         if Is_Control (Source (I)) then
            return Failure
              (Make_Fault (Err.Malformed_Input,
               "smtplib.address.control-character", I - Source'First + 1));
         end if;
      end loop;
      if Has_Non_Ascii (Source) then
         if not Options.Allow_Unicode then
            return Failure
              (Make_Fault (Err.Invalid_Input,
               "smtplib.address.invalid-domain", 1));
         elsif not Valid_Utf8 (Source) then
            return Failure
              (Make_Fault (Err.Malformed_Input,
               "smtplib.address.malformed-utf8", 1));
         end if;
      end if;

      --  Validate label by label.
      for I in Source'Range loop
         if Source (I) = '.' then
            if Label_Len = 0 then
               return Failure
                 (Make_Fault (Err.Invalid_Input,
                  "smtplib.address.invalid-label", I - Source'First + 1));
            end if;
            if Source (I - 1) = '-' then
               return Failure
                 (Make_Fault (Err.Invalid_Input,
                  "smtplib.address.invalid-label", I - Source'First));
            end if;
            Label_Len := 0;
            Label_Beg := I + 1;
         else
            if Label_Len = 0 then
               --  first character of a label: no leading hyphen
               if Source (I) = '-' then
                  return Failure
                    (Make_Fault (Err.Invalid_Input,
                     "smtplib.address.invalid-label", I - Source'First + 1));
               end if;
            end if;
            if not (Is_Ascii_Letter (Source (I)) or else Is_Ascii_Digit (Source (I))
                    or else Source (I) = '-'
                    or else (Options.Allow_Unicode
                             and then Character'Pos (Source (I)) >= 128))
            then
               return Failure
                 (Make_Fault (Err.Invalid_Input,
                  "smtplib.address.invalid-label", I - Source'First + 1));
            end if;
            Label_Len := Label_Len + 1;
            if Label_Len > 63 then
               return Failure
                 (Make_Fault (Err.Invalid_Input,
                  "smtplib.address.invalid-label", Label_Beg - Source'First + 1));
            end if;
         end if;
      end loop;

      if Label_Len = 0 then  --  empty final label (trailing dot or empty input)
         return Failure
           (Make_Fault (Err.Invalid_Input,
            "smtplib.address.invalid-domain", Source'Length));
      end if;
      if Source (Source'Last) = '-' then
         return Failure
           (Make_Fault (Err.Invalid_Input,
            "smtplib.address.invalid-label", Source'Length));
      end if;

      return Success
        ((Text      => Domain_Store.Of_String (Source),
          Non_Ascii => Has_Non_Ascii (Source)));
   end Parse_Domain;

   function Is_All_Ascii (Item : Domain) return Boolean is
     (not Item.Non_Ascii);

   function Requires_Smtputf8 (Item : Domain) return Boolean is
     (Item.Non_Ascii);

   function Label_Count (Item : Domain) return Positive is
      S     : constant String := Domain_Store.To_String (Item.Text);
      Count : Positive := 1;
   begin
      for C of S loop
         if C = '.' then
            Count := Count + 1;
         end if;
      end loop;
      return Count;
   end Label_Count;

   function Label (Item : Domain; Index : Positive) return String is
      S    : constant String := Domain_Store.To_String (Item.Text);
      Cur  : Positive := 1;
      Beg  : Integer := S'First;
   begin
      for I in S'Range loop
         if S (I) = '.' then
            if Cur = Index then
               return S (Beg .. I - 1);
            end if;
            Cur := Cur + 1;
            Beg := I + 1;
         end if;
      end loop;
      return S (Beg .. S'Last);
   end Label;

   function Display_Form (Item : Domain) return String is
     (Domain_Store.To_String (Item.Text));

   function To_Ascii (Item : Domain) return String is
     (Domain_Store.To_String (Item.Text));

   -------------------
   -- Domains_Equal --
   -------------------

   function Domains_Equal (Left, Right : Domain) return Boolean is
      L : constant String := Domain_Store.To_String (Left.Text);
      R : constant String := Domain_Store.To_String (Right.Text);
   begin
      if L'Length /= R'Length then
         return False;
      end if;
      for K in 0 .. L'Length - 1 loop
         if Ascii_Lower (L (L'First + K)) /= Ascii_Lower (R (R'First + K)) then
            return False;
         end if;
      end loop;
      return True;
   end Domains_Equal;

   ---------------------------------------------------------------------------
   --  Address literal
   ---------------------------------------------------------------------------

   function Valid_Ipv4 (S : String) return Boolean is
      Groups : Natural := 0;
      I      : Integer := S'First;
   begin
      if S'Length = 0 then
         return False;
      end if;
      loop
         declare
            Val   : Natural := 0;
            Ndigs : Natural := 0;
         begin
            while I <= S'Last and then Is_Ascii_Digit (S (I)) loop
               Val := Val * 10 + (Character'Pos (S (I)) - Character'Pos ('0'));
               Ndigs := Ndigs + 1;
               I := I + 1;
               exit when Ndigs = 3;
            end loop;
            if Ndigs = 0 or else Val > 255 then
               return False;
            end if;
            Groups := Groups + 1;
            exit when I > S'Last;
            if S (I) = '.' then
               I := I + 1;
               if I > S'Last then
                  return False;
               end if;
            else
               return False;
            end if;
         end;
      end loop;
      return Groups = 4;
   end Valid_Ipv4;

   procedure Count_Ipv6_Part
     (Part          : String;
      Allow_V4_Tail : Boolean;
      Groups        : out Natural;
      Ok            : out Boolean)
   is
      I         : Integer := Part'First;
      Seg_Start : Integer;
   begin
      Groups := 0;
      Ok := True;
      if Part'Length = 0 then
         return;
      end if;
      loop
         Seg_Start := I;
         while I <= Part'Last and then Part (I) /= ':' loop
            I := I + 1;
         end loop;
         declare
            Seg : constant String := Part (Seg_Start .. I - 1);
         begin
            if Seg'Length = 0 then
               Ok := False;
               return;
            end if;
            if Allow_V4_Tail and then I > Part'Last and then Contains_Dot (Seg)
            then
               if Valid_Ipv4 (Seg) then
                  Groups := Groups + 2;
               else
                  Ok := False;
                  return;
               end if;
            else
               if Seg'Length > 4 then
                  Ok := False;
                  return;
               end if;
               for C of Seg loop
                  if not Is_Hex (C) then
                     Ok := False;
                     return;
                  end if;
               end loop;
               Groups := Groups + 1;
            end if;
         end;
         exit when I > Part'Last;
         I := I + 1;  --  skip ':'
         if I > Part'Last then  --  a trailing single colon in this part
            Ok := False;
            return;
         end if;
      end loop;
   end Count_Ipv6_Part;

   function Valid_Ipv6 (S : String) return Boolean is
      Colon_Pairs : Natural := 0;
      Dbl         : Natural := 0;
   begin
      if S'Length = 0 then
         return False;
      end if;
      for I in S'First .. S'Last - 1 loop
         if S (I) = ':' and then S (I + 1) = ':' then
            Colon_Pairs := Colon_Pairs + 1;
            if Dbl = 0 then
               Dbl := I;
            end if;
         end if;
      end loop;
      if Colon_Pairs > 1 then  --  more than one "::" (or a ":::" run)
         return False;
      end if;

      if Colon_Pairs = 0 then
         if S (S'First) = ':' or else S (S'Last) = ':' then
            return False;
         end if;
         declare
            G  : Natural;
            Ok : Boolean;
         begin
            Count_Ipv6_Part (S, True, G, Ok);
            return Ok and then G = 8;
         end;
      else
         declare
            Left  : constant String := S (S'First .. Dbl - 1);
            Right : constant String := S (Dbl + 2 .. S'Last);
            LG, RG : Natural;
            LOk, ROk : Boolean;
         begin
            if Left'Length > 0 and then Left (Left'Last) = ':' then
               return False;
            end if;
            if Right'Length > 0 and then Right (Right'First) = ':' then
               return False;
            end if;
            Count_Ipv6_Part (Left, False, LG, LOk);
            Count_Ipv6_Part (Right, True, RG, ROk);
            return LOk and then ROk and then LG + RG <= 7;
         end;
      end if;
   end Valid_Ipv6;

   function Valid_General_Literal (Inner : String) return Boolean is
      Colon : Natural := 0;
   begin
      for I in Inner'Range loop
         if Inner (I) = ':' then
            Colon := I;
            exit;
         end if;
      end loop;
      if Colon = 0 or else Colon = Inner'First or else Colon = Inner'Last then
         return False;
      end if;
      --  Standardized-tag: Ldh-str beginning with a letter.
      if not Is_Ascii_Letter (Inner (Inner'First)) then
         return False;
      end if;
      for I in Inner'First .. Colon - 1 loop
         if not (Is_Ascii_Letter (Inner (I)) or else Is_Ascii_Digit (Inner (I))
                 or else Inner (I) = '-')
         then
            return False;
         end if;
      end loop;
      for I in Colon + 1 .. Inner'Last loop
         if not Is_Dcontent (Inner (I)) then
            return False;
         end if;
      end loop;
      return True;
   end Valid_General_Literal;

   ---------------------------
   -- Parse_Address_Literal --
   ---------------------------

   function Parse_Address_Literal
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Address_Literal_Result
   is
      pragma Unreferenced (Options);
      Ipv6_Tag : constant String := "IPv6:";
   begin
      if Source'Length < 2
        or else Source (Source'First) /= '['
        or else Source (Source'Last) /= ']'
      then
         return Failure
           (Make_Fault (Err.Invalid_Input,
            "smtplib.address.missing-brackets", 1));
      end if;
      declare
         Inner : constant String := Source (Source'First + 1 .. Source'Last - 1);
      begin
         if Inner'Length = 0 or else Inner'Length > Max_Literal_Octets then
            return Failure
              (Make_Fault (Err.Invalid_Input,
               "smtplib.address.invalid-literal", 2));
         end if;
         for C of Inner loop
            if Is_Control (C) then
               return Failure
                 (Make_Fault (Err.Malformed_Input,
                  "smtplib.address.control-character", 2));
            end if;
         end loop;

         if Inner'Length > Ipv6_Tag'Length
           and then Inner (Inner'First .. Inner'First + Ipv6_Tag'Length - 1)
                    = Ipv6_Tag
         then
            declare
               Addr : constant String :=
                 Inner (Inner'First + Ipv6_Tag'Length .. Inner'Last);
            begin
               if Valid_Ipv6 (Addr) then
                  return Success
                    ((Text => Literal_Store.Of_String (Inner),
                      Kind => Ipv6_Literal));
               end if;
            end;
            return Failure
              (Make_Fault (Err.Invalid_Input,
               "smtplib.address.invalid-literal", 2));
         elsif Valid_Ipv4 (Inner) then
            return Success
              ((Text => Literal_Store.Of_String (Inner), Kind => Ipv4_Literal));
         elsif Valid_General_Literal (Inner) then
            return Success
              ((Text => Literal_Store.Of_String (Inner),
                Kind => General_Literal));
         else
            return Failure
              (Make_Fault (Err.Invalid_Input,
               "smtplib.address.invalid-literal", 2));
         end if;
      end;
   end Parse_Address_Literal;

   function Kind (Item : Address_Literal) return Literal_Kind is
     (Item.Kind);

   function Serialize (Item : Address_Literal) return String is
     ("[" & Literal_Store.To_String (Item.Text) & "]");

   ---------------------------------------------------------------------------
   --  Mailbox domain
   ---------------------------------------------------------------------------

   function From_Domain (Item : Domain) return Mailbox_Domain is
     (Is_Literal => False, Dom => Item);

   function From_Literal (Item : Address_Literal) return Mailbox_Domain is
     (Is_Literal => True, Lit => Item);

   function Parse_Mailbox_Domain
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Mailbox_Domain_Result
   is
   begin
      if Source'Length >= 1 and then Source (Source'First) = '[' then
         declare
            R : constant Address_Literal_Result :=
              Parse_Address_Literal (Source, Options);
         begin
            if Is_Success (R) then
               return Success (From_Literal (Value (R)));
            else
               return Failure (Error (R));
            end if;
         end;
      else
         declare
            R : constant Domain_Result := Parse_Domain (Source, Options);
         begin
            if Is_Success (R) then
               return Success (From_Domain (Value (R)));
            else
               return Failure (Error (R));
            end if;
         end;
      end if;
   end Parse_Mailbox_Domain;

   function Is_Literal (Item : Mailbox_Domain) return Boolean is
     (Item.Is_Literal);

   function As_Domain (Item : Mailbox_Domain) return Domain is
     (Item.Dom);

   function As_Literal (Item : Mailbox_Domain) return Address_Literal is
     (Item.Lit);

   function Requires_Smtputf8 (Item : Mailbox_Domain) return Boolean is
     (if Item.Is_Literal then False else Item.Dom.Non_Ascii);

   function Serialize (Item : Mailbox_Domain) return String is
     (if Item.Is_Literal then Serialize (Item.Lit) else Display_Form (Item.Dom));

   ---------------------------------------------------------------------------
   --  Envelope mailbox
   ---------------------------------------------------------------------------

   function Make_Envelope_Mailbox
     (Local  : Local_Part;
      Domain : Mailbox_Domain) return Envelope_Mailbox is
     (Local => Local, Domain => Domain);

   function Parse_Envelope_Mailbox
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Envelope_Mailbox_Result
   is
      At_Pos   : Natural := 0;
      Multiple : Boolean := False;
   begin
      if Source'Length = 0 then
         return Failure
           (Make_Fault (Err.Invalid_Input, "smtplib.address.missing-at", 1));
      end if;

      if Source (Source'First) = '"' then
         declare
            I      : Integer := Source'First + 1;
            Closed : Natural := 0;
         begin
            while I <= Source'Last loop
               if Source (I) = '\' then
                  I := I + 2;
               elsif Source (I) = '"' then
                  Closed := I;
                  exit;
               else
                  I := I + 1;
               end if;
            end loop;
            if Closed = 0 then
               return Failure
                 (Make_Fault (Err.Malformed_Input,
                  "smtplib.address.malformed-quoting", 1));
            end if;
            if Closed = Source'Last or else Source (Closed + 1) /= '@' then
               return Failure
                 (Make_Fault (Err.Invalid_Input,
                  "smtplib.address.missing-at", Closed - Source'First + 1));
            end if;
            At_Pos := Closed + 1;
         end;
      else
         for I in Source'Range loop
            if Source (I) = '@' then
               if At_Pos = 0 then
                  At_Pos := I;
               else
                  Multiple := True;
               end if;
            end if;
         end loop;
         if Multiple then
            return Failure
              (Make_Fault (Err.Malformed_Input,
               "smtplib.address.multiple-at", At_Pos - Source'First + 1));
         end if;
         if At_Pos = 0 then
            return Failure
              (Make_Fault (Err.Invalid_Input, "smtplib.address.missing-at", 1));
         end if;
      end if;

      declare
         Local_R : constant Local_Part_Result :=
           Parse_Local_Part (Source (Source'First .. At_Pos - 1), Options);
         Dom_R   : constant Mailbox_Domain_Result :=
           Parse_Mailbox_Domain (Source (At_Pos + 1 .. Source'Last), Options);
      begin
         if not Is_Success (Local_R) then
            return Failure (Error (Local_R));
         end if;
         if not Is_Success (Dom_R) then
            return Failure (Error (Dom_R));
         end if;
         return Success
           (Make_Envelope_Mailbox
              (Value (Local_R),
               Value (Dom_R)));
      end;
   end Parse_Envelope_Mailbox;

   function Local_Of (Item : Envelope_Mailbox) return Local_Part is
     (Item.Local);

   function Domain_Of (Item : Envelope_Mailbox) return Mailbox_Domain is
     (Item.Domain);

   function Requires_Smtputf8 (Item : Envelope_Mailbox) return Boolean is
     (Item.Local.Non_Ascii or else Requires_Smtputf8 (Item.Domain));

   function Serialize (Item : Envelope_Mailbox) return String is
     (Serialize (Item.Local) & "@" & Serialize (Item.Domain));

   function Mailboxes_Equal
     (Left, Right  : Envelope_Mailbox;
      Local_Policy : Local_Case_Policy) return Boolean
   is
   begin
      if Left.Domain.Is_Literal /= Right.Domain.Is_Literal then
         return False;
      end if;
      if not Local_Parts_Equal (Left.Local, Right.Local, Local_Policy) then
         return False;
      end if;
      if Left.Domain.Is_Literal then
         return Literal_Store.To_String (Left.Domain.Lit.Text)
              = Literal_Store.To_String (Right.Domain.Lit.Text);
      else
         return Domains_Equal (Left.Domain.Dom, Right.Domain.Dom);
      end if;
   end Mailboxes_Equal;

   ---------------------------------------------------------------------------
   --  Reverse and forward paths
   ---------------------------------------------------------------------------

   function Reverse_Path_Of (Item : Envelope_Mailbox) return Reverse_Path is
     (Is_Null => False, Mbox => Item);

   function Parse_Reverse_Path
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Reverse_Path_Result
   is
   begin
      if Source = "<>" then
         return Success (Null_Reverse_Path);
      end if;
      if Source'Length >= 2
        and then Source (Source'First) = '<'
        and then Source (Source'Last) = '>'
      then
         declare
            Inner : constant String :=
              Source (Source'First + 1 .. Source'Last - 1);
            R     : constant Envelope_Mailbox_Result :=
              Parse_Envelope_Mailbox (Inner, Options);
         begin
            if Is_Success (R) then
               return Success
                 (Reverse_Path_Of (Value (R)));
            else
               return Failure (Error (R));
            end if;
         end;
      elsif Options.Mode = Compatible then
         declare
            R : constant Envelope_Mailbox_Result :=
              Parse_Envelope_Mailbox (Source, Options);
         begin
            if Is_Success (R) then
               return Success
                 (Reverse_Path_Of (Value (R)));
            else
               return Failure (Error (R));
            end if;
         end;
      else
         return Failure
           (Make_Fault (Err.Invalid_Input,
            "smtplib.address.missing-brackets", 1));
      end if;
   end Parse_Reverse_Path;

   function Is_Null (Item : Reverse_Path) return Boolean is
     (Item.Is_Null);

   function Mailbox (Item : Reverse_Path) return Envelope_Mailbox is
     (Item.Mbox);

   function Serialize (Item : Reverse_Path) return String is
     (if Item.Is_Null then "<>" else "<" & Serialize (Item.Mbox) & ">");

   function Forward_Path_Of (Item : Envelope_Mailbox) return Forward_Path is
     (Mbox => Item);

   function Parse_Forward_Path
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Forward_Path_Result
   is
   begin
      if Source = "<>" then
         return Failure
           (Make_Fault (Err.Invalid_Input,
            "smtplib.address.null-forward-path", 1));
      end if;
      if Source'Length >= 2
        and then Source (Source'First) = '<'
        and then Source (Source'Last) = '>'
      then
         declare
            Inner : constant String :=
              Source (Source'First + 1 .. Source'Last - 1);
            R     : constant Envelope_Mailbox_Result :=
              Parse_Envelope_Mailbox (Inner, Options);
         begin
            if Is_Success (R) then
               return Success (Forward_Path_Of (Value (R)));
            else
               return Failure (Error (R));
            end if;
         end;
      elsif Options.Mode = Compatible then
         declare
            R : constant Envelope_Mailbox_Result :=
              Parse_Envelope_Mailbox (Source, Options);
         begin
            if Is_Success (R) then
               return Success (Forward_Path_Of (Value (R)));
            else
               return Failure (Error (R));
            end if;
         end;
      else
         return Failure
           (Make_Fault (Err.Invalid_Input,
            "smtplib.address.missing-brackets", 1));
      end if;
   end Parse_Forward_Path;

   function Mailbox (Item : Forward_Path) return Envelope_Mailbox is
     (Item.Mbox);

   function Serialize (Item : Forward_Path) return String is
     ("<" & Serialize (Item.Mbox) & ">");

   ---------------------------------------------------------------------------
   --  Header mailbox, group, header address
   ---------------------------------------------------------------------------

   function Trim_Spaces (S : String) return String is
      First : Integer := S'First;
      Last  : Integer := S'Last;
   begin
      while First <= Last and then S (First) = ' ' loop
         First := First + 1;
      end loop;
      while Last >= First and then S (Last) = ' ' loop
         Last := Last - 1;
      end loop;
      return S (First .. Last);
   end Trim_Spaces;

   function Make_Header_Mailbox
     (Mailbox      : Envelope_Mailbox;
      Display_Name : String := "") return Header_Mailbox is
     (Mbox        => Mailbox,
      Has_Display => Display_Name'Length > 0,
      Display     => Display_Store.Clamp (Display_Name));

   function Parse_Header_Mailbox
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Header_Mailbox_Result
   is
      T  : constant String := Trim_Spaces (Source);
      Lt : Natural := 0;
   begin
      if T'Length = 0 then
         return Failure
           (Make_Fault (Err.Invalid_Input, "smtplib.address.missing-at", 1));
      end if;
      for I in T'Range loop
         if T (I) = '<' then
            Lt := I;
         end if;
      end loop;
      if Lt = 0 then
         declare
            R : constant Envelope_Mailbox_Result :=
              Parse_Envelope_Mailbox (T, Options);
         begin
            if Is_Success (R) then
               return Success
                 (Make_Header_Mailbox (Value (R)));
            else
               return Failure (Error (R));
            end if;
         end;
      end if;

      if T (T'Last) /= '>' then
         return Failure
           (Make_Fault (Err.Malformed_Input,
            "smtplib.address.missing-brackets", T'Length));
      end if;
      declare
         Display : constant String := Trim_Spaces (T (T'First .. Lt - 1));
         Addr    : constant String := T (Lt + 1 .. T'Last - 1);
      begin
         for C of Display loop
            if Is_Control (C) then
               return Failure
                 (Make_Fault (Err.Malformed_Input,
                  "smtplib.address.control-character", 1));
            end if;
         end loop;
         if Has_Non_Ascii (Display)
           and then not (Options.Allow_Unicode and then Valid_Utf8 (Display))
         then
            return Failure
              (Make_Fault (Err.Malformed_Input,
               "smtplib.address.malformed-utf8", 1));
         end if;
         declare
            R : constant Envelope_Mailbox_Result :=
              Parse_Envelope_Mailbox (Addr, Options);

            function Unquote (D : String) return String is
              (if D'Length >= 2
                 and then D (D'First) = '"' and then D (D'Last) = '"'
               then D (D'First + 1 .. D'Last - 1)
               else D);
         begin
            if not Is_Success (R) then
               return Failure (Error (R));
            end if;
            return Success
              (Make_Header_Mailbox
                 (Value (R), Unquote (Display)));
         end;
      end;
   end Parse_Header_Mailbox;

   function Mailbox (Item : Header_Mailbox) return Envelope_Mailbox is
     (Item.Mbox);

   function Has_Display_Name (Item : Header_Mailbox) return Boolean is
     (Item.Has_Display);

   function Display_Name (Item : Header_Mailbox) return String is
     (Display_Store.To_String (Item.Display));

   function Empty_Group (Name : String) return Address_Group is
     (Name    => Group_Name_Store.Clamp (Name),
      Count   => 0,
      Members => [others => <>]);

   function Add_Member
     (Group  : Address_Group;
      Member : Header_Mailbox) return Address_Group
   is
      Result : Address_Group := Group;
   begin
      if Result.Count < Max_Group_Members then
         Result.Count := Result.Count + 1;
         Result.Members (Result.Count) := Member;
      end if;
      return Result;
   end Add_Member;

   function Group_Name (Item : Address_Group) return String is
     (Group_Name_Store.To_String (Item.Name));

   function Is_Empty (Item : Address_Group) return Boolean is
     (Item.Count = 0);

   function Member_Count (Item : Address_Group) return Natural is
     (Item.Count);

   function Member
     (Item : Address_Group; Index : Positive) return Header_Mailbox is
     (Item.Members (Index));

   function From_Mailbox (Item : Header_Mailbox) return Header_Address is
     (Is_Group => False, Mbox => Item);

   function From_Group (Item : Address_Group) return Header_Address is
     (Is_Group => True, Grp => Item);

   function Is_Group (Item : Header_Address) return Boolean is
     (Item.Is_Group);

   function As_Mailbox (Item : Header_Address) return Header_Mailbox is
     (Item.Mbox);

   function As_Group (Item : Header_Address) return Address_Group is
     (Item.Grp);

end Smtplib.Addresses;
