package body Smtplib.Headers is

   package Err renames Smtplib.Errors;

   ---------------------------------------------------------------------------
   --  Low-level character classification (ASCII, locale-independent)
   ---------------------------------------------------------------------------

   function Ascii_Lower (C : Character) return Character is
     (if C in 'A' .. 'Z'
      then Character'Val (Character'Pos (C) + 32)
      else C);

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

   --  Case-insensitive ASCII equality of two strings.
   function Names_Equal_Fold (Left, Right : String) return Boolean is
   begin
      if Left'Length /= Right'Length then
         return False;
      end if;
      for K in 0 .. Left'Length - 1 loop
         if Ascii_Lower (Left (Left'First + K))
           /= Ascii_Lower (Right (Right'First + K))
         then
            return False;
         end if;
      end loop;
      return True;
   end Names_Equal_Fold;

   ---------------------------------------------------------------------------
   --  Error helper
   ---------------------------------------------------------------------------

   function Header_Error
     (Kind : Err.Error_Kind; Key : String) return Err.Error is
     (Err.Make
        (Kind        => Kind,
         Domain      => Err.Message_Domain,
         Phase       => Err.Preparation_Phase,
         Message_Key => Key));

   ---------------------------------------------------------------------------
   --  Configured limits
   ---------------------------------------------------------------------------

   function Limits_From
     (Limits : Smtplib.Limits.Resource_Limits) return Header_Limits
   is
      use type Smtplib.Limits.Limit_Value;
      function Clamp_Pos (V : Smtplib.Limits.Limit_Value) return Positive is
        (if V > Smtplib.Limits.Limit_Value (Positive'Last)
         then Positive'Last
         else Positive (V));
   begin
      return
        (Max_Name_Length     => Clamp_Pos (Limits.Max_Header_Name_Length),
         Max_Semantic_Length => Clamp_Pos (Limits.Max_Semantic_Header_Length),
         Max_Header_Count    => Clamp_Pos (Limits.Max_Header_Count));
   end Limits_From;

   ---------------------------------------------------------------------------
   --  Known fields and reserved names
   ---------------------------------------------------------------------------

   function Canonical_Name (Field : Known_Field) return String is
     (case Field is
         when Field_Date         => "Date",
         when Field_From         => "From",
         when Field_Sender       => "Sender",
         when Field_Reply_To     => "Reply-To",
         when Field_To           => "To",
         when Field_Cc           => "Cc",
         when Field_Bcc          => "Bcc",
         when Field_Subject      => "Subject",
         when Field_Message_Id   => "Message-ID",
         when Field_In_Reply_To  => "In-Reply-To",
         when Field_References   => "References",
         when Field_Mime_Version => "MIME-Version");

   function Is_Reserved_Name (Name : String) return Boolean is
   begin
      --  Every modeled RFC 5322 message-level field is reserved.
      for F in Known_Field loop
         if Names_Equal_Fold (Name, Canonical_Name (F)) then
            return True;
         end if;
      end loop;
      --  The Content-* fields the MIME layer owns are reserved too, so a custom
      --  field never shadows them at the message level.
      return
        Names_Equal_Fold (Name, "Content-Type")
        or else Names_Equal_Fold (Name, "Content-Transfer-Encoding")
        or else Names_Equal_Fold (Name, "Content-Disposition")
        or else Names_Equal_Fold (Name, "Content-ID")
        or else Names_Equal_Fold (Name, "Content-Description")
        or else Names_Equal_Fold (Name, "Content-Language");
   end Is_Reserved_Name;

   ---------------------------------------------------------------------------
   --  Field name
   ---------------------------------------------------------------------------

   --  Whether C is a legal header-name character (printable ASCII, not ':').
   function Is_Name_Char (C : Character) return Boolean is
      P : constant Natural := Character'Pos (C);
   begin
      return P in 33 .. 126 and then C /= ':';
   end Is_Name_Char;

   function Make_Field_Name
     (Name   : String;
      Limits : Header_Limits := Default_Header_Limits) return Name_Result
   is
      Cap : constant Positive :=
        (if Limits.Max_Name_Length < Max_Name_Storage
         then Limits.Max_Name_Length else Max_Name_Storage);
   begin
      if Name'Length = 0 then
         return
           (Ok => False,
            The_Error =>
              Header_Error (Err.Invalid_Input, "smtplib.header.empty-name"));
      end if;
      if Name'Length > Cap then
         return
           (Ok => False,
            The_Error =>
              Header_Error
                (Err.Limit_Exceeded, "smtplib.header.name-too-long"));
      end if;
      for C of Name loop
         if not Is_Name_Char (C) then
            return
              (Ok => False,
               The_Error =>
                 Header_Error
                   (Err.Invalid_Input, "smtplib.header.invalid-name"));
         end if;
      end loop;
      if Is_Reserved_Name (Name) then
         return
           (Ok => False,
            The_Error =>
              Header_Error (Err.Rejected, "smtplib.header.reserved-name"));
      end if;
      return
        (Ok => True, The_Value => (Text => Name_Store.Of_String (Name)));
   end Make_Field_Name;

   function Name_Text (Item : Field_Name) return String is
     (Name_Store.To_String (Item.Text));

   function Is_Success (R : Name_Result) return Boolean is (R.Ok);

   function Value (R : Name_Result) return Field_Name is (R.The_Value);

   function Error (R : Name_Result) return Smtplib.Errors.Error is
     (R.The_Error);

   ---------------------------------------------------------------------------
   --  Semantic text
   ---------------------------------------------------------------------------

   function Make_Semantic_Text
     (Text   : String;
      Limits : Header_Limits := Default_Header_Limits) return Semantic_Result
   is
      Cap : constant Positive :=
        (if Limits.Max_Semantic_Length < Max_Semantic_Storage
         then Limits.Max_Semantic_Length else Max_Semantic_Storage);
   begin
      if Text'Length > Cap then
         return
           (Ok => False,
            The_Error =>
              Header_Error
                (Err.Limit_Exceeded, "smtplib.header.value-too-long"));
      end if;
      for C of Text loop
         if Is_Control (C) then
            return
              (Ok => False,
               The_Error =>
                 Header_Error
                   (Err.Invalid_Input, "smtplib.header.control-character"));
         end if;
      end loop;
      if Has_Non_Ascii (Text) and then not Valid_Utf8 (Text) then
         return
           (Ok => False,
            The_Error =>
              Header_Error
                (Err.Malformed_Input, "smtplib.header.invalid-utf8"));
      end if;
      return
        (Ok => True,
         The_Value => (Content => Semantic_Store.Of_String (Text)));
   end Make_Semantic_Text;

   function Text (Item : Semantic_Text) return String is
     (Semantic_Store.To_String (Item.Content));

   function Is_Success (R : Semantic_Result) return Boolean is (R.Ok);

   function Value (R : Semantic_Result) return Semantic_Text is (R.The_Value);

   function Error (R : Semantic_Result) return Smtplib.Errors.Error is
     (R.The_Error);

   ---------------------------------------------------------------------------
   --  Date
   ---------------------------------------------------------------------------

   function Is_Leap (Y : Year_Number) return Boolean is
     (Y mod 4 = 0 and then (Y mod 100 /= 0 or else Y mod 400 = 0));

   function Days_In_Month (M : Month_Name; Y : Year_Number) return Day_Number is
     (case M is
         when January | March | May | July | August | October | December => 31,
         when April | June | September | November => 30,
         when February => (if Is_Leap (Y) then 29 else 28));

   function Make_Date
     (Year                : Year_Number;
      Month               : Month_Name;
      Day                 : Day_Number;
      Hour                : Hour_Number;
      Minute              : Minute_Number;
      Second              : Second_Number  := 0;
      Zone_Offset_Minutes : Zone_Offset    := 0) return Date_Result is
   begin
      if Day > Days_In_Month (Month, Year) then
         return
           (Ok => False,
            The_Error =>
              Header_Error (Err.Invalid_Input, "smtplib.header.invalid-date"));
      end if;
      return
        (Ok        => True,
         The_Value =>
           (Year                => Year,
            Month               => Month,
            Day                 => Day,
            Hour                => Hour,
            Minute              => Minute,
            Second              => Second,
            Zone_Offset_Minutes => Zone_Offset_Minutes));
   end Make_Date;

   function Is_Success (R : Date_Result) return Boolean is (R.Ok);
   function Value (R : Date_Result) return Header_Date is (R.The_Value);
   function Error (R : Date_Result) return Smtplib.Errors.Error is (R.The_Error);

   function Year (Item : Header_Date) return Year_Number is (Item.Year);
   function Month (Item : Header_Date) return Month_Name is (Item.Month);
   function Day (Item : Header_Date) return Day_Number is (Item.Day);
   function Hour (Item : Header_Date) return Hour_Number is (Item.Hour);
   function Minute (Item : Header_Date) return Minute_Number is (Item.Minute);
   function Second (Item : Header_Date) return Second_Number is (Item.Second);

   function Zone_Offset_Minutes (Item : Header_Date) return Zone_Offset is
     (Item.Zone_Offset_Minutes);

   ---------------------------------------------------------------------------
   --  Message identifier
   ---------------------------------------------------------------------------

   --  Whether C may appear in a message-id half: printable ASCII, no space,
   --  no angle bracket, and no '@'.
   function Is_Id_Char (C : Character) return Boolean is
      P : constant Natural := Character'Pos (C);
   begin
      return P in 33 .. 126
        and then C /= '@' and then C /= '<' and then C /= '>';
   end Is_Id_Char;

   function Valid_Id_Half (S : String) return Boolean is
   begin
      if S'Length = 0 then
         return False;
      end if;
      for C of S loop
         if not Is_Id_Char (C) then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Id_Half;

   function Make_Message_Id (Left, Right : String) return Message_Id_Result is
   begin
      if Left'Length > Max_Id_Left_Storage
        or else Right'Length > Max_Id_Right_Storage
        or else not Valid_Id_Half (Left)
        or else not Valid_Id_Half (Right)
      then
         return
           (Ok => False,
            The_Error =>
              Header_Error
                (Err.Invalid_Input, "smtplib.header.invalid-message-id"));
      end if;
      return
        (Ok        => True,
         The_Value =>
           (Left  => Id_Left_Store.Of_String (Left),
            Right => Id_Right_Store.Of_String (Right)));
   end Make_Message_Id;

   function Parse_Message_Id (Source : String) return Message_Id_Result is
      At_Pos : Natural := 0;
   begin
      if Source'Length < 3
        or else Source (Source'First) /= '<'
        or else Source (Source'Last) /= '>'
      then
         return
           (Ok => False,
            The_Error =>
              Header_Error
                (Err.Invalid_Input, "smtplib.header.invalid-message-id"));
      end if;
      declare
         Inner : constant String :=
           Source (Source'First + 1 .. Source'Last - 1);
      begin
         for I in Inner'Range loop
            if Inner (I) = '@' then
               At_Pos := I;
               exit;
            end if;
         end loop;
         if At_Pos = 0 then
            return
              (Ok => False,
               The_Error =>
                 Header_Error
                   (Err.Invalid_Input, "smtplib.header.invalid-message-id"));
         end if;
         return
           Make_Message_Id
             (Inner (Inner'First .. At_Pos - 1),
              Inner (At_Pos + 1 .. Inner'Last));
      end;
   end Parse_Message_Id;

   function Is_Success (R : Message_Id_Result) return Boolean is (R.Ok);
   function Value (R : Message_Id_Result) return Message_Id is (R.The_Value);
   function Error (R : Message_Id_Result) return Smtplib.Errors.Error is
     (R.The_Error);

   function Id_Left (Item : Message_Id) return String is
     (Id_Left_Store.To_String (Item.Left));

   function Id_Right (Item : Message_Id) return String is
     (Id_Right_Store.To_String (Item.Right));

   ---------------------------------------------------------------------------
   --  MIME-Version
   ---------------------------------------------------------------------------

   function Make_Mime_Version (Major, Minor : Natural) return Mime_Version is
     (Major => Major, Minor => Minor);

   function Major (Item : Mime_Version) return Natural is (Item.Major);
   function Minor (Item : Mime_Version) return Natural is (Item.Minor);

   ---------------------------------------------------------------------------
   --  Lists
   ---------------------------------------------------------------------------

   function Append
     (List : Mailbox_List;
      Item : Smtplib.Addresses.Header_Mailbox) return Mailbox_List is
   begin
      if List.Count >= Max_From_Mailboxes then
         return List;
      end if;
      return R : Mailbox_List := List do
         R.Count := List.Count + 1;
         R.Items (R.Count) := Item;
      end return;
   end Append;

   function Count (List : Mailbox_List) return Natural is (List.Count);

   function Element
     (List : Mailbox_List; Index : Positive)
      return Smtplib.Addresses.Header_Mailbox is
     (List.Items (Index));

   function Append
     (List : Address_List;
      Item : Smtplib.Addresses.Header_Address) return Address_List is
   begin
      if List.Count >= Max_List_Addresses then
         return List;
      end if;
      return R : Address_List := List do
         R.Count := List.Count + 1;
         R.Items (R.Count) := Item;
      end return;
   end Append;

   function Count (List : Address_List) return Natural is (List.Count);

   function Element
     (List : Address_List; Index : Positive)
      return Smtplib.Addresses.Header_Address is
     (List.Items (Index));

   function Append
     (List : Message_Id_List; Item : Message_Id) return Message_Id_List is
   begin
      if List.Count >= Max_Message_Ids then
         return List;
      end if;
      return R : Message_Id_List := List do
         R.Count := List.Count + 1;
         R.Items (R.Count) := Item;
      end return;
   end Append;

   function Count (List : Message_Id_List) return Natural is (List.Count);

   function Element
     (List : Message_Id_List; Index : Positive) return Message_Id is
     (List.Items (Index));

   ---------------------------------------------------------------------------
   --  Header set
   ---------------------------------------------------------------------------

   function Empty_Set
     (Limits : Header_Limits := Default_Header_Limits) return Header_Set is
     (Config => Limits, others => <>);

   function Limits (Set : Header_Set) return Header_Limits is (Set.Config);

   function Field_Count (Set : Header_Set) return Natural is
      N : Natural := 0;

      procedure Bump (Present : Boolean) is
      begin
         if Present then
            N := N + 1;
         end if;
      end Bump;
   begin
      Bump (Set.Has_Date);
      Bump (Set.Has_From);
      Bump (Set.Has_Sender);
      Bump (Set.Has_Reply_To);
      Bump (Set.Has_To);
      Bump (Set.Has_Cc);
      Bump (Set.Has_Bcc);
      Bump (Set.Has_Subject);
      Bump (Set.Has_Message_Id);
      Bump (Set.Has_In_Reply_To);
      Bump (Set.Has_References);
      Bump (Set.Has_Mime_Version);
      return N + Set.Custom_Count + Set.Opaque_Count;
   end Field_Count;

   --  Whether one more field would still respect the configured count limit.
   function Has_Room (Set : Header_Set) return Boolean is
     (Field_Count (Set) < Set.Config.Max_Header_Count);

   function Duplicate return Set_Result is
     (Ok => False,
      The_Error =>
        Header_Error (Err.Conflict, "smtplib.header.duplicate-singleton"));

   function Too_Many return Set_Result is
     (Ok => False,
      The_Error =>
        Header_Error (Err.Limit_Exceeded, "smtplib.header.too-many-headers"));

   function Set_Date (Set : Header_Set; Value : Header_Date) return Set_Result is
   begin
      if Set.Has_Date then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_Date := True;
         R.The_Value.Date_Value := Value;
      end return;
   end Set_Date;

   function Set_From (Set : Header_Set; Value : Mailbox_List) return Set_Result is
   begin
      if Value.Count = 0 then
         return
           (Ok => False,
            The_Error =>
              Header_Error (Err.Invalid_Input, "smtplib.header.empty-from"));
      elsif Set.Has_From then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_From := True;
         R.The_Value.From_Value := Value;
      end return;
   end Set_From;

   function Set_Sender
     (Set : Header_Set; Value : Smtplib.Addresses.Header_Mailbox)
      return Set_Result is
   begin
      if Set.Has_Sender then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_Sender := True;
         R.The_Value.Sender_Value := Value;
      end return;
   end Set_Sender;

   function Set_Reply_To
     (Set : Header_Set; Value : Address_List) return Set_Result is
   begin
      if Set.Has_Reply_To then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_Reply_To := True;
         R.The_Value.Reply_To_Value := Value;
      end return;
   end Set_Reply_To;

   function Set_To (Set : Header_Set; Value : Address_List) return Set_Result is
   begin
      if Set.Has_To then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_To := True;
         R.The_Value.To_Value := Value;
      end return;
   end Set_To;

   function Set_Cc (Set : Header_Set; Value : Address_List) return Set_Result is
   begin
      if Set.Has_Cc then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_Cc := True;
         R.The_Value.Cc_Value := Value;
      end return;
   end Set_Cc;

   function Set_Bcc (Set : Header_Set; Value : Address_List) return Set_Result is
   begin
      if Set.Has_Bcc then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_Bcc := True;
         R.The_Value.Bcc_Value := Value;
      end return;
   end Set_Bcc;

   function Set_Subject
     (Set : Header_Set; Value : Semantic_Text) return Set_Result is
   begin
      if Set.Has_Subject then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_Subject := True;
         R.The_Value.Subject_Value := Value;
      end return;
   end Set_Subject;

   function Set_Message_Id
     (Set : Header_Set; Value : Message_Id) return Set_Result is
   begin
      if Set.Has_Message_Id then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_Message_Id := True;
         R.The_Value.Message_Id_Value := Value;
      end return;
   end Set_Message_Id;

   function Set_In_Reply_To
     (Set : Header_Set; Value : Message_Id_List) return Set_Result is
   begin
      if Set.Has_In_Reply_To then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_In_Reply_To := True;
         R.The_Value.In_Reply_To_Value := Value;
      end return;
   end Set_In_Reply_To;

   function Set_References
     (Set : Header_Set; Value : Message_Id_List) return Set_Result is
   begin
      if Set.Has_References then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_References := True;
         R.The_Value.References_Value := Value;
      end return;
   end Set_References;

   function Set_Mime_Version
     (Set : Header_Set; Value : Mime_Version) return Set_Result is
   begin
      if Set.Has_Mime_Version then
         return Duplicate;
      elsif not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Has_Mime_Version := True;
         R.The_Value.Mime_Version_Value := Value;
      end return;
   end Set_Mime_Version;

   function Add_Custom_Field
     (Set : Header_Set; Name : String; Value : String) return Set_Result
   is
      Name_R : constant Name_Result := Make_Field_Name (Name, Set.Config);
      Val_R  : constant Semantic_Result :=
        Make_Semantic_Text (Value, Set.Config);
   begin
      if not Name_R.Ok then
         return (Ok => False, The_Error => Name_R.The_Error);
      elsif not Val_R.Ok then
         return (Ok => False, The_Error => Val_R.The_Error);
      elsif Set.Custom_Count >= Max_Custom_Fields or else not Has_Room (Set) then
         return Too_Many;
      end if;
      return R : Set_Result := (Ok => True, The_Value => Set) do
         R.The_Value.Custom_Count := Set.Custom_Count + 1;
         R.The_Value.Customs (R.The_Value.Custom_Count) :=
           (Name  => Name_R.The_Value.Text,
            Value => Val_R.The_Value.Content);
      end return;
   end Add_Custom_Field;

   ---------------------------------------------------------------------------
   --  Reading back
   ---------------------------------------------------------------------------

   function Is_Success (R : Set_Result) return Boolean is (R.Ok);
   function Value (R : Set_Result) return Header_Set is (R.The_Value);
   function Error (R : Set_Result) return Smtplib.Errors.Error is (R.The_Error);

   function Has_Date (Set : Header_Set) return Boolean is (Set.Has_Date);
   function Date (Set : Header_Set) return Header_Date is (Set.Date_Value);

   function Has_From (Set : Header_Set) return Boolean is (Set.Has_From);
   function From (Set : Header_Set) return Mailbox_List is (Set.From_Value);

   function Has_Sender (Set : Header_Set) return Boolean is (Set.Has_Sender);
   function Sender (Set : Header_Set) return Smtplib.Addresses.Header_Mailbox is
     (Set.Sender_Value);

   function Has_Reply_To (Set : Header_Set) return Boolean is (Set.Has_Reply_To);
   function Reply_To (Set : Header_Set) return Address_List is
     (Set.Reply_To_Value);

   function Has_To (Set : Header_Set) return Boolean is (Set.Has_To);
   function To (Set : Header_Set) return Address_List is (Set.To_Value);

   function Has_Cc (Set : Header_Set) return Boolean is (Set.Has_Cc);
   function Cc (Set : Header_Set) return Address_List is (Set.Cc_Value);

   function Has_Bcc (Set : Header_Set) return Boolean is (Set.Has_Bcc);
   function Bcc (Set : Header_Set) return Address_List is (Set.Bcc_Value);

   function Has_Subject (Set : Header_Set) return Boolean is (Set.Has_Subject);
   function Subject (Set : Header_Set) return Semantic_Text is
     (Set.Subject_Value);

   function Has_Message_Id (Set : Header_Set) return Boolean is
     (Set.Has_Message_Id);
   function Message_Id_Of (Set : Header_Set) return Message_Id is
     (Set.Message_Id_Value);

   function Has_In_Reply_To (Set : Header_Set) return Boolean is
     (Set.Has_In_Reply_To);
   function In_Reply_To (Set : Header_Set) return Message_Id_List is
     (Set.In_Reply_To_Value);

   function Has_References (Set : Header_Set) return Boolean is
     (Set.Has_References);
   function References (Set : Header_Set) return Message_Id_List is
     (Set.References_Value);

   function Has_Mime_Version (Set : Header_Set) return Boolean is
     (Set.Has_Mime_Version);
   function Mime_Version_Of (Set : Header_Set) return Mime_Version is
     (Set.Mime_Version_Value);

   function Custom_Field_Count (Set : Header_Set) return Natural is
     (Set.Custom_Count);

   function Custom_Field_Name (Set : Header_Set; Index : Positive) return String is
     (Name_Store.To_String (Set.Customs (Index).Name));

   function Custom_Field_Value (Set : Header_Set; Index : Positive) return String is
     (Semantic_Store.To_String (Set.Customs (Index).Value));

   function Opaque_Field_Count (Set : Header_Set) return Natural is
     (Set.Opaque_Count);

   function Opaque_Field (Set : Header_Set; Index : Positive) return String is
     (Opaque_Store.To_String (Set.Opaques (Index).Content));

   function Is_Transformation_Restricted (Set : Header_Set) return Boolean is
     (Set.Restricted);

   function Unsafe_Choices
     (Set : Header_Set) return Smtplib.Unsafe.Unsafe_Choice_Set is
     (Set.Choices);

end Smtplib.Headers;
