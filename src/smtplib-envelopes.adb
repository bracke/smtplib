with Smtplib.Xtext;

package body Smtplib.Envelopes is

   package Err renames Smtplib.Errors;

   --  Encode an ASCII String as octets for the xtext codec.
   function To_Octets (S : String) return Smtplib.Octet_Array is
      R : Smtplib.Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         R (R'First + I) := Smtplib.Octet (Character'Pos (S (S'First + I)));
      end loop;
      return R;
   end To_Octets;

   function Envelope_Error (Key : String; Kind : Err.Error_Kind) return Err.Error is
     (Err.Make
        (Kind        => Kind,
         Domain      => Err.Envelope_Domain,
         Phase       => Err.Preparation_Phase,
         Message_Key => Key));

   ---------------------------------------------------------------------------
   --  Recipient identifier
   ---------------------------------------------------------------------------

   function Id_Number (Id : Recipient_Id) return Positive is (Id.Number);

   overriding function "=" (Left, Right : Recipient_Id) return Boolean is
     (Left.Number = Right.Number);

   ---------------------------------------------------------------------------
   --  Notification set
   ---------------------------------------------------------------------------

   function Is_Success (R : Notification_Result) return Boolean is (R.Ok);
   function Value (R : Notification_Result) return Notification_Set is
     (R.The_Value);
   function Error (R : Notification_Result) return Err.Error is (R.The_Error);

   function Make_Notification
     (Selection : Notify_Selection) return Notification_Result
   is
      Others_Set : constant Boolean :=
        Selection (Notify_Success) or else Selection (Notify_Failure)
        or else Selection (Notify_Delay);
   begin
      if Selection (Notify_Never) and then Others_Set then
         return
           (Ok        => False,
            The_Error =>
              Envelope_Error
                ("smtplib.dsn.notify-never-exclusive", Err.Invalid_Input));
      elsif Selection (Notify_Never) then
         return (Ok => True, The_Value => Never_Notification);
      elsif not Others_Set then
         return (Ok => True, The_Value => Unspecified_Notification);
      else
         return
           (Ok        => True,
            The_Value =>
              (State => State_Conditions,
               Flags =>
                 [Notify_Never   => False,
                  Notify_Success => Selection (Notify_Success),
                  Notify_Failure => Selection (Notify_Failure),
                  Notify_Delay   => Selection (Notify_Delay)]));
      end if;
   end Make_Notification;

   function Is_Unspecified (Item : Notification_Set) return Boolean is
     (Item.State = State_Unspecified);

   function Is_Never (Item : Notification_Set) return Boolean is
     (Item.State = State_Never);

   function Notifies_On
     (Item : Notification_Set; Condition : Dsn_Notify) return Boolean is
     (case Condition is
         when Notify_Never => Item.State = State_Never,
         when others       =>
           Item.State = State_Conditions and then Item.Flags (Condition));

   function To_Parameter (Item : Notification_Set) return String is
   begin
      case Item.State is
         when State_Unspecified =>
            return "";
         when State_Never =>
            return "NEVER";
         when State_Conditions =>
            declare
               Result : String (1 .. 32) := [others => ' '];
               Last   : Natural := 0;

               procedure Append (Token : String) is
               begin
                  if Last > 0 then
                     Last := Last + 1;
                     Result (Last) := ',';
                  end if;
                  Result (Last + 1 .. Last + Token'Length) := Token;
                  Last := Last + Token'Length;
               end Append;
            begin
               if Item.Flags (Notify_Success) then
                  Append ("SUCCESS");
               end if;
               if Item.Flags (Notify_Failure) then
                  Append ("FAILURE");
               end if;
               if Item.Flags (Notify_Delay) then
                  Append ("DELAY");
               end if;
               return Result (1 .. Last);
            end;
      end case;
   end To_Parameter;

   ---------------------------------------------------------------------------
   --  Envelope identifier
   ---------------------------------------------------------------------------

   function Is_Success (R : Envelope_Id_Result) return Boolean is (R.Ok);
   function Value (R : Envelope_Id_Result) return Envelope_Id is (R.The_Value);
   function Error (R : Envelope_Id_Result) return Err.Error is (R.The_Error);

   --  Whether every octet of S is printable US-ASCII (space through '~').
   function Printable_Ascii (S : String) return Boolean is
   begin
      for C of S loop
         if Character'Pos (C) not in 32 .. 126 then
            return False;
         end if;
      end loop;
      return True;
   end Printable_Ascii;

   function Make_Envelope_Id (Value : String) return Envelope_Id_Result is
   begin
      if Value'Length = 0 then
         return
           (Ok        => False,
            The_Error =>
              Envelope_Error ("smtplib.dsn.empty-envid", Err.Invalid_Input));
      elsif Value'Length > Max_Envid_Octets then
         return
           (Ok        => False,
            The_Error =>
              Envelope_Error ("smtplib.dsn.envid-too-long", Err.Limit_Exceeded));
      elsif not Printable_Ascii (Value) then
         return
           (Ok        => False,
            The_Error =>
              Envelope_Error ("smtplib.dsn.invalid-envid", Err.Malformed_Input));
      else
         return
           (Ok        => True,
            The_Value =>
              (Present => True, Raw => Envid_Store.Of_String (Value)));
      end if;
   end Make_Envelope_Id;

   function Is_Present (Item : Envelope_Id) return Boolean is (Item.Present);

   function Raw_Value (Item : Envelope_Id) return String is
     (Envid_Store.To_String (Item.Raw));

   function To_Xtext (Item : Envelope_Id) return String is
     (Smtplib.Xtext.Encode (To_Octets (Envid_Store.To_String (Item.Raw))));

   ---------------------------------------------------------------------------
   --  Original recipient
   ---------------------------------------------------------------------------

   function Is_Success (R : Original_Recipient_Result) return Boolean is (R.Ok);
   function Value (R : Original_Recipient_Result) return Original_Recipient is
     (R.The_Value);
   function Error (R : Original_Recipient_Result) return Err.Error is
     (R.The_Error);

   --  Whether S is a valid RFC 5321 atom token (non-empty atext, used for the
   --  ORCPT address type).
   function Valid_Atom (S : String) return Boolean is
   begin
      if S'Length = 0 then
         return False;
      end if;
      for C of S loop
         if not (C in 'A' .. 'Z' or else C in 'a' .. 'z'
                 or else C in '0' .. '9'
                 or else C in '!' | '#' | '$' | '%' | '&' | ''' | '*' | '+'
                            | '-' | '/' | '=' | '?' | '^' | '_' | '`'
                            | '{' | '|' | '}' | '~')
         then
            return False;
         end if;
      end loop;
      return True;
   end Valid_Atom;

   function Make_Original_Recipient
     (Address   : String;
      Addr_Type : String := "rfc822") return Original_Recipient_Result is
   begin
      if not Valid_Atom (Addr_Type) or else Addr_Type'Length > Max_Addr_Type_Octets
      then
         return
           (Ok        => False,
            The_Error =>
              Envelope_Error ("smtplib.dsn.invalid-orcpt-type", Err.Invalid_Input));
      elsif Address'Length = 0 then
         return
           (Ok        => False,
            The_Error =>
              Envelope_Error ("smtplib.dsn.empty-orcpt", Err.Invalid_Input));
      elsif Address'Length > Max_Orcpt_Address_Octets then
         return
           (Ok        => False,
            The_Error =>
              Envelope_Error ("smtplib.dsn.orcpt-too-long", Err.Limit_Exceeded));
      elsif not Printable_Ascii (Address) then
         return
           (Ok        => False,
            The_Error =>
              Envelope_Error ("smtplib.dsn.invalid-orcpt", Err.Malformed_Input));
      else
         return
           (Ok        => True,
            The_Value =>
              (Present   => True,
               Addr_Type => Addr_Type_Store.Of_String (Addr_Type),
               Address   => Orcpt_Address_Store.Of_String (Address)));
      end if;
   end Make_Original_Recipient;

   function Is_Present (Item : Original_Recipient) return Boolean is
     (Item.Present);

   function Addr_Type (Item : Original_Recipient) return String is
     (Addr_Type_Store.To_String (Item.Addr_Type));

   function Address (Item : Original_Recipient) return String is
     (Orcpt_Address_Store.To_String (Item.Address));

   function To_Xtext (Item : Original_Recipient) return String is
     (Smtplib.Xtext.Encode
        (To_Octets
           (Addr_Type_Store.To_String (Item.Addr_Type) & ";"
            & Orcpt_Address_Store.To_String (Item.Address))));

   ---------------------------------------------------------------------------
   --  Envelope recipient
   ---------------------------------------------------------------------------

   function Path (Item : Envelope_Recipient) return Smtplib.Addresses.Forward_Path
   is (Item.Path);

   function Options (Item : Envelope_Recipient) return Recipient_Options is
     (Item.Options);

   function Id (Item : Envelope_Recipient) return Recipient_Id is (Item.Id);

   ---------------------------------------------------------------------------
   --  Envelope
   ---------------------------------------------------------------------------

   function Is_Success (R : Add_Result) return Boolean is (R.Ok);
   function Value (R : Add_Result) return Envelope is (R.The_Value);
   function Error (R : Add_Result) return Err.Error is (R.The_Error);

   function Create_Envelope
     (Reverse_Path : Smtplib.Addresses.Reverse_Path;
      Options      : Envelope_Options := Default_Envelope_Options) return Envelope
   is
   begin
      return
        (Reverse_Path => Reverse_Path,
         Options      => Options,
         Count        => 0,
         Next_Id      => 1,
         Recipients   => [others => <>]);
   end Create_Envelope;

   function Add_Recipient
     (Env     : Envelope;
      Path    : Smtplib.Addresses.Forward_Path;
      Options : Recipient_Options := Default_Recipient_Options) return Add_Result
   is
      Result : Envelope := Env;
   begin
      if Result.Count >= Max_Recipients then
         return
           (Ok        => False,
            The_Error =>
              Envelope_Error
                ("smtplib.envelope.too-many-recipients", Err.Limit_Exceeded));
      end if;
      Result.Count := Result.Count + 1;
      Result.Recipients (Result.Count) :=
        (Path    => Path,
         Options => Options,
         Id      => (Number => Result.Next_Id));
      Result.Next_Id := Result.Next_Id + 1;
      return (Ok => True, The_Value => Result);
   end Add_Recipient;

   function Reverse_Path
     (Env : Envelope) return Smtplib.Addresses.Reverse_Path is
     (Env.Reverse_Path);

   function Options (Env : Envelope) return Envelope_Options is (Env.Options);

   function Recipient_Count (Env : Envelope) return Natural is (Env.Count);

   function Recipient
     (Env : Envelope; Index : Positive) return Envelope_Recipient is
     (Env.Recipients (Index));

end Smtplib.Envelopes;
