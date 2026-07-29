with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib.Addresses;
with Smtplib.Errors;
with Smtplib.Network;
with Smtplib.Protocol.Commands;

with Protocol_Support;

package body Command_Tests is

   package Addr renames Smtplib.Addresses;
   package Net renames Smtplib.Network;
   package Cmd renames Smtplib.Protocol.Commands;
   package PS renames Protocol_Support;

   use type Cmd.Verb;
   use type Smtplib.Errors.Error_Domain;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   --  The wire form of a valid command as text.
   function Wire (C : Cmd.Command) return String is
     (PS.To_String (Cmd.Wire (C)));

   function A_Reverse (Text : String) return Addr.Reverse_Path is
      Res : constant Addr.Reverse_Path_Result := Addr.Parse_Reverse_Path (Text);
   begin
      Assert (Addr.Is_Success (Res), "parse reverse path " & Text);
      return Addr.Value (Res);
   end A_Reverse;

   function A_Forward (Text : String) return Addr.Forward_Path is
      Res : constant Addr.Forward_Path_Result := Addr.Parse_Forward_Path (Text);
   begin
      Assert (Addr.Is_Success (Res), "parse forward path " & Text);
      return Addr.Value (Res);
   end A_Forward;

   ---------------------------------------------------------------------------
   --  SMTP-CMD-001: fixed verbs serialize to exact bytes.
   ---------------------------------------------------------------------------

   procedure Test_Fixed_Verbs (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Wire (Cmd.Data) = "DATA" & CRLF, "DATA");
      Assert (Wire (Cmd.Rset) = "RSET" & CRLF, "RSET");
      Assert (Wire (Cmd.Noop) = "NOOP" & CRLF, "NOOP");
      Assert (Wire (Cmd.Quit) = "QUIT" & CRLF, "QUIT");
      Assert (Wire (Cmd.Starttls) = "STARTTLS" & CRLF, "STARTTLS");
      Assert (Cmd.Verb_Of (Cmd.Data) = Cmd.Verb_Data, "verb recorded");
      Assert (Cmd.Image (Cmd.Quit) = "QUIT", "image has no CRLF");
      Assert (Cmd.Wire_Length (Cmd.Data) = 6, "wire length incl CRLF");
   end Test_Fixed_Verbs;

   ---------------------------------------------------------------------------
   --  SMTP-CMD-002: EHLO/HELO carry the announced identity.
   ---------------------------------------------------------------------------

   procedure Test_Ehlo_Helo (T : in out Fixture) is
      pragma Unreferenced (T);
      Id : constant Net.Ehlo_Identity :=
        Net.To_Ehlo_Identity ("client.example.com");
   begin
      Assert (Wire (Cmd.Ehlo (Id)) = "EHLO client.example.com" & CRLF, "EHLO");
      Assert (Wire (Cmd.Helo (Id)) = "HELO client.example.com" & CRLF, "HELO");
   end Test_Ehlo_Helo;

   ---------------------------------------------------------------------------
   --  SMTP-CMD-003: MAIL/RCPT with typed paths and ESMTP parameters.
   ---------------------------------------------------------------------------

   procedure Test_Mail_Rcpt (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Wire (Cmd.Mail (A_Reverse ("<alice@example.com>")))
              = "MAIL FROM:<alice@example.com>" & CRLF, "MAIL FROM");
      Assert (Wire (Cmd.Mail (Addr.Null_Reverse_Path))
              = "MAIL FROM:<>" & CRLF, "MAIL FROM null reverse path");
      Assert (Wire (Cmd.Mail (A_Reverse ("<a@b>"), "SIZE=4096 BODY=8BITMIME"))
              = "MAIL FROM:<a@b> SIZE=4096 BODY=8BITMIME" & CRLF,
              "MAIL with parameters");
      Assert (Wire (Cmd.Rcpt (A_Forward ("<bob@example.com>")))
              = "RCPT TO:<bob@example.com>" & CRLF, "RCPT TO");
      Assert (Wire (Cmd.Rcpt (A_Forward ("<c@d>"), "NOTIFY=SUCCESS"))
              = "RCPT TO:<c@d> NOTIFY=SUCCESS" & CRLF, "RCPT with parameters");
   end Test_Mail_Rcpt;

   ---------------------------------------------------------------------------
   --  SMTP-CMD-004: BDAT length and LAST marker.
   ---------------------------------------------------------------------------

   procedure Test_Bdat (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Wire (Cmd.Bdat (1024)) = "BDAT 1024" & CRLF, "BDAT n");
      Assert (Wire (Cmd.Bdat (0, Last => True)) = "BDAT 0 LAST" & CRLF,
              "BDAT 0 LAST");
      Assert (Wire (Cmd.Bdat (7, Last => True)) = "BDAT 7 LAST" & CRLF,
              "BDAT n LAST");
   end Test_Bdat;

   ---------------------------------------------------------------------------
   --  SMTP-CMD-005: AUTH with and without an initial response.
   ---------------------------------------------------------------------------

   procedure Test_Auth (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Wire (Cmd.Auth ("LOGIN")) = "AUTH LOGIN" & CRLF, "AUTH LOGIN");
      Assert (Wire (Cmd.Auth ("PLAIN", "AGFsaWNlAHNlY3JldA==", Has_Initial => True))
              = "AUTH PLAIN AGFsaWNlAHNlY3JldA==" & CRLF,
              "AUTH PLAIN with initial response");
   end Test_Auth;

   ---------------------------------------------------------------------------
   --  SMTP-CMD-006: injection guard -- CR/LF/NUL in an operand is rejected.
   ---------------------------------------------------------------------------

   procedure Test_Injection_Guard (T : in out Fixture) is
      pragma Unreferenced (T);
      Bad_Params : constant Cmd.Command :=
        Cmd.Mail (A_Reverse ("<a@b>"), "SIZE=1" & CRLF & "RSET");
      Bad_Auth   : constant Cmd.Command :=
        Cmd.Auth ("PLAIN", "abc" & ASCII.LF & "def", Has_Initial => True);
      Bad_Nul    : constant Cmd.Command :=
        Cmd.Rcpt (A_Forward ("<a@b>"), "X=" & ASCII.NUL);
   begin
      Assert (not Cmd.Is_Valid (Bad_Params),
              "CRLF in MAIL parameters rejected");
      Assert (not Cmd.Is_Valid (Bad_Auth), "LF in AUTH response rejected");
      Assert (not Cmd.Is_Valid (Bad_Nul), "NUL in RCPT parameters rejected");
      --  The rejection carries a structured error, not a wire form.
      declare
         E : constant Smtplib.Errors.Error := Cmd.Error_Of (Bad_Params);
      begin
         Assert (Smtplib.Errors.Domain (E)
                 = Smtplib.Errors.Smtp_Protocol_Domain,
                 "error domain is smtp protocol");
      end;
   end Test_Injection_Guard;

   ---------------------------------------------------------------------------
   --  SMTP-CMD-007: an over-length line is rejected before the wire.
   ---------------------------------------------------------------------------

   procedure Test_Over_Length (T : in out Fixture) is
      pragma Unreferenced (T);
      Huge : constant String (1 .. Cmd.Max_Command_Storage) := [others => 'x'];
      C    : constant Cmd.Command := Cmd.Auth ("PLAIN", Huge, Has_Initial => True);
   begin
      Assert (not Cmd.Is_Valid (C), "over-length command rejected");
      Assert (Cmd.Wire_Length (C) = 0, "invalid command has no wire form");
   end Test_Over_Length;

   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test (Caller.Create
        ("SMTP-CMD-001: fixed verbs serialize exactly", Test_Fixed_Verbs'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-CMD-002: EHLO/HELO identity", Test_Ehlo_Helo'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-CMD-003: MAIL/RCPT typed paths and parameters",
         Test_Mail_Rcpt'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-CMD-004: BDAT length and LAST", Test_Bdat'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-CMD-005: AUTH with/without initial response", Test_Auth'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-CMD-006: injection guard rejects CR/LF/NUL",
         Test_Injection_Guard'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-CMD-007: over-length line rejected", Test_Over_Length'Access));
   end Add_Tests;

end Command_Tests;
