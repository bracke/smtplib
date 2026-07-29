--  Smtplib.Protocol.Commands -- body: typed serialization with injection guard.

package body Smtplib.Protocol.Commands is

   CR : constant Smtplib.Octet := 13;
   LF : constant Smtplib.Octet := 10;

   ---------------------------------------------------------------------------
   --  String / octet helpers
   ---------------------------------------------------------------------------

   function As_Octets (S : String) return Smtplib.Octet_Array is
      Result : Smtplib.Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Result (Result'First + I) :=
           Smtplib.Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Result;
   end As_Octets;

   function As_String (Bytes : Smtplib.Octet_Array) return String is
      Result : String (1 .. Bytes'Length);
   begin
      for I in 0 .. Bytes'Length - 1 loop
         Result (Result'First + I) :=
           Character'Val (Natural (Bytes (Bytes'First + I)));
      end loop;
      return Result;
   end As_String;

   --  A control octet that must never appear in a command line, so no operand
   --  can smuggle a second command onto the wire (section 45).
   function Is_Injecting (B : Smtplib.Octet) return Boolean is
     (B = CR or else B = LF or else B = 0);

   ---------------------------------------------------------------------------
   --  Error construction for a rejected command
   ---------------------------------------------------------------------------

   function Rejection (Message_Key : String; Detail : String) return Command is
      E : constant Smtplib.Errors.Error :=
        Smtplib.Errors.With_Argument
          (Smtplib.Errors.Make
             (Kind        => Smtplib.Errors.Malformed_Input,
              Domain      => Smtplib.Errors.Smtp_Protocol_Domain,
              Phase       => Smtplib.Errors.Preparation_Phase,
              Message_Key => Message_Key),
           Name  => "detail",
           Value => Detail);
   begin
      return (Ok => False, Kind => Verb_Noop, Len => 0,
              Bytes => [others => 0], Err => E);
   end Rejection;

   ---------------------------------------------------------------------------
   --  Central builder: validate the line and store its octets plus CRLF.
   ---------------------------------------------------------------------------

   --  Build a command from its verb and its line text (WITHOUT the terminating
   --  CRLF). The line is rejected when it carries an injecting control octet or
   --  when it (plus CRLF) would exceed the hard storage ceiling.
   function Build (Kind : Verb; Line : String) return Command is
      Line_Octets : constant Smtplib.Octet_Array := As_Octets (Line);
      Total       : constant Natural := Line'Length + 2;
   begin
      if Total > Max_Command_Storage then
         return Rejection
           ("smtplib.protocol.command-too-long", "length overflow");
      end if;
      for B of Line_Octets loop
         if Is_Injecting (B) then
            return Rejection
              ("smtplib.protocol.command-control-char",
               "CR, LF, or NUL in a command operand");
         end if;
      end loop;
      return Result : Command do
         Result.Ok := True;
         Result.Kind := Kind;
         Result.Len := Total;
         Result.Bytes (1 .. Line'Length) := Line_Octets;
         Result.Bytes (Line'Length + 1) := CR;
         Result.Bytes (Line'Length + 2) := LF;
      end return;
   end Build;

   ---------------------------------------------------------------------------
   --  Image
   ---------------------------------------------------------------------------

   function Image (C : Command) return String is
     (if C.Len >= 2 then As_String (C.Bytes (1 .. C.Len - 2)) else "");

   ---------------------------------------------------------------------------
   --  Constructors
   ---------------------------------------------------------------------------

   function Ehlo (Identity : Smtplib.Network.Ehlo_Identity) return Command is
     (Build (Verb_Ehlo, "EHLO " & Smtplib.Network.Ehlo_Image (Identity)));

   function Helo (Identity : Smtplib.Network.Ehlo_Identity) return Command is
     (Build (Verb_Helo, "HELO " & Smtplib.Network.Ehlo_Image (Identity)));

   function Mail
     (Sender     : Smtplib.Addresses.Reverse_Path;
      Parameters : String := "") return Command
   is
      Base : constant String :=
        "MAIL FROM:" & Smtplib.Addresses.Serialize (Sender);
   begin
      if Parameters = "" then
         return Build (Verb_Mail, Base);
      else
         return Build (Verb_Mail, Base & " " & Parameters);
      end if;
   end Mail;

   function Rcpt
     (Recipient  : Smtplib.Addresses.Forward_Path;
      Parameters : String := "") return Command
   is
      Base : constant String :=
        "RCPT TO:" & Smtplib.Addresses.Serialize (Recipient);
   begin
      if Parameters = "" then
         return Build (Verb_Rcpt, Base);
      else
         return Build (Verb_Rcpt, Base & " " & Parameters);
      end if;
   end Rcpt;

   function Data return Command is (Build (Verb_Data, "DATA"));

   function Bdat
     (Length : Smtplib.Octet_Count; Last : Boolean := False) return Command is
     (Build
        (Verb_Bdat,
         "BDAT " & Smtplib.Protocol.Decimal (Length)
         & (if Last then " LAST" else "")));

   function Rset return Command is (Build (Verb_Rset, "RSET"));
   function Noop return Command is (Build (Verb_Noop, "NOOP"));
   function Quit return Command is (Build (Verb_Quit, "QUIT"));
   function Starttls return Command is (Build (Verb_Starttls, "STARTTLS"));

   function Auth
     (Mechanism        : String;
      Initial_Response : String := "";
      Has_Initial      : Boolean := False) return Command is
     (if Has_Initial
      then Build (Verb_Auth, "AUTH " & Mechanism & " " & Initial_Response)
      else Build (Verb_Auth, "AUTH " & Mechanism));

end Smtplib.Protocol.Commands;
