with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib.Addresses; use Smtplib.Addresses;
with Smtplib.Errors;

package body Address_Tests is

   CR : constant Character := Character'Val (13);

   Utf8 : constant Parse_Options :=
     (Mode              => Strict,
      Allow_Unicode     => True,
      Max_Local_Octets  => 64,
      Max_Domain_Octets => 255);

   --  U+00FC (ü) as UTF-8 bytes, independent of source encoding.
   U_Umlaut : constant String :=
     Character'Val (16#C3#) & Character'Val (16#BC#);

   ---------------------------------------------------------------------------
   --  Local part
   ---------------------------------------------------------------------------

   --  ADDR-LOCAL-001: a plain dot-atom parses and serializes unchanged.
   procedure Test_Local_Dot_Atom (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Local_Part_Result := Parse_Local_Part ("john.doe");
   begin
      Assert (Is_Success (R), "dot-atom parses");
      Assert (Semantic (Value (R)) = "john.doe", "semantic preserved");
      Assert (not Requires_Quoting (Value (R)), "no quoting needed");
      Assert (Serialize (Value (R)) = "john.doe", "serializes as dot-atom");
      Assert (Is_Ascii (Value (R)), "ascii");
   end Test_Local_Dot_Atom;

   --  ADDR-LOCAL-002: a quoted local part keeps its space and re-quotes.
   procedure Test_Local_Quoted (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Local_Part_Result := Parse_Local_Part ("""john doe""");
   begin
      Assert (Is_Success (R), "quoted parses");
      Assert (Semantic (Value (R)) = "john doe", "space preserved");
      Assert (Requires_Quoting (Value (R)), "quoting required");
      Assert (Serialize (Value (R)) = """john doe""", "re-quotes on serialize");
   end Test_Local_Quoted;

   --  ADDR-LOCAL-003: escaped content decodes and re-escapes exactly.
   procedure Test_Local_Escaped (T : in out Fixture) is
      pragma Unreferenced (T);
      --  Source: "a\"b"  ->  semantic  a"b
      R : constant Local_Part_Result := Parse_Local_Part ("""a\""b""");
   begin
      Assert (Is_Success (R), "escaped quoted parses");
      Assert (Semantic (Value (R)) = "a""b", "escape decodes");
      Assert (Serialize (Value (R)) = """a\""b""", "re-escapes on serialize");
   end Test_Local_Escaped;

   --  ADDR-LOCAL-004: a UTF-8 local part needs SMTPUTF8; rejected in ASCII mode.
   procedure Test_Local_Utf8 (T : in out Fixture) is
      pragma Unreferenced (T);
      Ok  : constant Local_Part_Result :=
        Parse_Local_Part ("b" & U_Umlaut & "cher", Utf8);
      Bad : constant Local_Part_Result :=
        Parse_Local_Part ("b" & U_Umlaut & "cher");
   begin
      Assert (Is_Success (Ok), "utf-8 accepted when enabled");
      Assert (not Is_Ascii (Value (Ok)), "flagged non-ascii");
      Assert (not Is_Success (Bad), "utf-8 rejected in ascii mode");
   end Test_Local_Utf8;

   --  ADDR-LOCAL-005: an unterminated quoted string is rejected with a position.
   procedure Test_Local_Malformed (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Local_Part_Result := Parse_Local_Part ("""abc");
   begin
      Assert (not Is_Success (R), "unterminated quote rejected");
      Assert
        (Smtplib.Errors.Message_Key (Error (R))
           = "smtplib.address.malformed-quoting",
         "malformed-quoting key");
   end Test_Local_Malformed;

   --  ADDR-LOCAL-006: case is preserved exactly, never folded.
   procedure Test_Local_Case_Preserved (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Local_Part_Result := Parse_Local_Part ("John.Doe");
   begin
      Assert (Is_Success (R), "mixed case parses");
      Assert (Semantic (Value (R)) = "John.Doe", "case preserved verbatim");
   end Test_Local_Case_Preserved;

   --  ADDR-LOCAL-007: a bare CR in the local part is rejected as a control.
   procedure Test_Local_Control (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Local_Part_Result := Parse_Local_Part ("a" & CR & "b");
   begin
      Assert (not Is_Success (R), "bare CR rejected");
      Assert
        (Smtplib.Errors.Message_Key (Error (R))
           = "smtplib.address.control-character",
         "control-character key");
   end Test_Local_Control;

   --  ADDR-LOCAL-008: an overlength local part is rejected.
   procedure Test_Local_Overlength (T : in out Fixture) is
      pragma Unreferenced (T);
      Long : constant String (1 .. 65) := [others => 'a'];
      R    : constant Local_Part_Result := Parse_Local_Part (Long);
   begin
      Assert (not Is_Success (R), "65-octet local part rejected");
      Assert
        (Smtplib.Errors.Message_Key (Error (R))
           = "smtplib.address.local-part-too-long",
         "too-long key");
   end Test_Local_Overlength;

   ---------------------------------------------------------------------------
   --  Domain
   ---------------------------------------------------------------------------

   --  ADDR-DOMAIN-001: a valid domain parses with the right labels.
   procedure Test_Domain_Valid (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Domain_Result := Parse_Domain ("mail.example.com");
   begin
      Assert (Is_Success (R), "domain parses");
      Assert (Is_All_Ascii (Value (R)), "all ascii");
      Assert (Label_Count (Value (R)) = 3, "three labels");
      Assert (Label (Value (R), 1) = "mail", "first label");
      Assert (Label (Value (R), 3) = "com", "last label");
   end Test_Domain_Valid;

   --  ADDR-DOMAIN-002: malformed domains are rejected (empty label, leading
   --  hyphen).
   procedure Test_Domain_Invalid (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (not Is_Success (Parse_Domain ("a..b")), "empty label rejected");
      Assert (not Is_Success (Parse_Domain ("-bad.com")), "leading hyphen");
      Assert (not Is_Success (Parse_Domain ("bad-.com")), "trailing hyphen");
   end Test_Domain_Invalid;

   --  ADDR-DOMAIN-003: domain comparison is ASCII case-insensitive.
   procedure Test_Domain_Case (T : in out Fixture) is
      pragma Unreferenced (T);
      A : constant Domain_Result := Parse_Domain ("MX1.Example.COM");
      B : constant Domain_Result := Parse_Domain ("mx1.example.com");
      C : constant Domain_Result := Parse_Domain ("other.com");
   begin
      Assert (Domains_Equal (Value (A), Value (B)), "case-insensitive equal");
      Assert (not Domains_Equal (Value (A), Value (C)), "different unequal");
   end Test_Domain_Case;

   --  ADDR-DOMAIN-004: the fold is locale-independent (pure ASCII table).
   procedure Test_Domain_Locale (T : in out Fixture) is
      pragma Unreferenced (T);
      A : constant Domain_Result := Parse_Domain ("ABCDEFGHIJKLMNOPQRSTUVWXYZ.io");
      B : constant Domain_Result := Parse_Domain ("abcdefghijklmnopqrstuvwxyz.io");
   begin
      Assert
        (Domains_Equal (Value (A), Value (B)),
         "A..Z fold to a..z independent of locale");
   end Test_Domain_Locale;

   ---------------------------------------------------------------------------
   --  Address literal
   ---------------------------------------------------------------------------

   --  ADDR-LITERAL-001: an IPv4 literal parses and serializes back.
   procedure Test_Literal_Ipv4 (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Address_Literal_Result :=
        Parse_Address_Literal ("[192.0.2.1]");
   begin
      Assert (Is_Success (R), "ipv4 literal parses");
      Assert (Kind (Value (R)) = Ipv4_Literal, "kind ipv4");
      Assert (Serialize (Value (R)) = "[192.0.2.1]", "serializes back");
   end Test_Literal_Ipv4;

   --  ADDR-LITERAL-002: an IPv6 literal parses, including compression.
   procedure Test_Literal_Ipv6 (T : in out Fixture) is
      pragma Unreferenced (T);
      R1 : constant Address_Literal_Result :=
        Parse_Address_Literal ("[IPv6:2001:db8::1]");
      R2 : constant Address_Literal_Result :=
        Parse_Address_Literal ("[IPv6:::1]");
      R3 : constant Address_Literal_Result :=
        Parse_Address_Literal ("[IPv6:::ffff:192.0.2.1]");
   begin
      Assert (Is_Success (R1), "compressed ipv6 parses");
      Assert (Kind (Value (R1)) = Ipv6_Literal, "kind ipv6");
      Assert (Is_Success (R2), "loopback ipv6 parses");
      Assert (Is_Success (R3), "embedded ipv4 parses");
   end Test_Literal_Ipv6;

   --  ADDR-LITERAL-003: malformed literals are rejected.
   procedure Test_Literal_Invalid (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert
        (not Is_Success (Parse_Address_Literal ("[999.1.1.1]")),
         "out-of-range ipv4 rejected");
      Assert
        (not Is_Success (Parse_Address_Literal ("[IPv6:gggg::1]")),
         "bad ipv6 rejected");
      Assert
        (not Is_Success (Parse_Address_Literal ("1.2.3.4")),
         "missing brackets rejected");
   end Test_Literal_Invalid;

   ---------------------------------------------------------------------------
   --  Envelope mailbox and comparison
   ---------------------------------------------------------------------------

   --  ADDR-MBOX-001: an envelope mailbox parses and serializes without angle
   --  brackets.
   procedure Test_Mailbox_Parse (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Envelope_Mailbox_Result :=
        Parse_Envelope_Mailbox ("john.doe@example.com");
   begin
      Assert (Is_Success (R), "mailbox parses");
      Assert
        (Serialize (Value (R)) = "john.doe@example.com",
         "serializes without brackets");
      Assert (not Requires_Smtputf8 (Value (R)), "ascii mailbox");
   end Test_Mailbox_Parse;

   --  ADDR-MBOX-002: multiple unquoted '@' and missing '@' are rejected.
   procedure Test_Mailbox_At (T : in out Fixture) is
      pragma Unreferenced (T);
      Multi : constant Envelope_Mailbox_Result :=
        Parse_Envelope_Mailbox ("a@b@c.com");
      None  : constant Envelope_Mailbox_Result :=
        Parse_Envelope_Mailbox ("abc.com");
   begin
      Assert (not Is_Success (Multi), "multiple @ rejected");
      Assert
        (Smtplib.Errors.Message_Key (Error (Multi))
           = "smtplib.address.multiple-at",
         "multiple-at key");
      Assert (not Is_Success (None), "missing @ rejected");
   end Test_Mailbox_At;

   --  ADDR-MBOX-003: a UTF-8 local part makes the mailbox require SMTPUTF8.
   procedure Test_Mailbox_Smtputf8 (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant Envelope_Mailbox_Result :=
        Parse_Envelope_Mailbox ("b" & U_Umlaut & "@example.com", Utf8);
   begin
      Assert (Is_Success (R), "utf-8 mailbox parses");
      Assert (Requires_Smtputf8 (Value (R)), "requires smtputf8");
   end Test_Mailbox_Smtputf8;

   --  ADDR-CMP-001: local-part comparison honours the explicit case policy and
   --  never folds on its own.
   procedure Test_Cmp_Local (T : in out Fixture) is
      pragma Unreferenced (T);
      A : constant Local_Part_Result := Parse_Local_Part ("John");
      B : constant Local_Part_Result := Parse_Local_Part ("john");
   begin
      Assert
        (not Local_Parts_Equal (Value (A), Value (B), Case_Sensitive),
         "case-sensitive: John /= john");
      Assert
        (Local_Parts_Equal (Value (A), Value (B), Ascii_Case_Insensitive),
         "case-insensitive on request: John = john");
   end Test_Cmp_Local;

   --  ADDR-CMP-002: mailbox comparison folds the domain but respects the
   --  local-part policy.
   procedure Test_Cmp_Mailbox (T : in out Fixture) is
      pragma Unreferenced (T);
      A : constant Envelope_Mailbox_Result :=
        Parse_Envelope_Mailbox ("John@Example.COM");
      B : constant Envelope_Mailbox_Result :=
        Parse_Envelope_Mailbox ("John@example.com");
      C : constant Envelope_Mailbox_Result :=
        Parse_Envelope_Mailbox ("john@example.com");
   begin
      Assert
        (Mailboxes_Equal (Value (A), Value (B), Case_Sensitive),
         "domain case folded, local part identical");
      Assert
        (not Mailboxes_Equal (Value (A), Value (C), Case_Sensitive),
         "local part not folded under Case_Sensitive");
   end Test_Cmp_Mailbox;

   --  ADDR-GROUP-001: a group is built and read; it is a header-only construct.
   procedure Test_Group (T : in out Fixture) is
      pragma Unreferenced (T);
      M : constant Envelope_Mailbox_Result :=
        Parse_Envelope_Mailbox ("a@b.com");
      G : Address_Group := Empty_Group ("Team");
      HA : Header_Address;
   begin
      Assert (Is_Empty (G), "group starts empty");
      G := Add_Member (G, Make_Header_Mailbox (Value (M)));
      Assert (Member_Count (G) = 1, "one member");
      Assert (Group_Name (G) = "Team", "name preserved");
      HA := From_Group (G);
      Assert (Is_Group (HA), "header address is a group, never a path");
   end Test_Group;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("ADDR-LOCAL-001: dot-atom", Test_Local_Dot_Atom'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-LOCAL-002: quoted", Test_Local_Quoted'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-LOCAL-003: escaped", Test_Local_Escaped'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-LOCAL-004: utf-8", Test_Local_Utf8'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-LOCAL-005: malformed", Test_Local_Malformed'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-LOCAL-006: case preserved",
         Test_Local_Case_Preserved'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-LOCAL-007: control char", Test_Local_Control'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-LOCAL-008: overlength",
         Test_Local_Overlength'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-DOMAIN-001: valid", Test_Domain_Valid'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-DOMAIN-002: invalid", Test_Domain_Invalid'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-DOMAIN-003: case fold", Test_Domain_Case'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-DOMAIN-004: locale-independent",
         Test_Domain_Locale'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-LITERAL-001: ipv4", Test_Literal_Ipv4'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-LITERAL-002: ipv6", Test_Literal_Ipv6'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-LITERAL-003: invalid",
         Test_Literal_Invalid'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-MBOX-001: parse", Test_Mailbox_Parse'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-MBOX-002: at signs", Test_Mailbox_At'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-MBOX-003: smtputf8", Test_Mailbox_Smtputf8'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-CMP-001: local policy", Test_Cmp_Local'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-CMP-002: mailbox", Test_Cmp_Mailbox'Access));
      Suite.Add_Test
        (Caller.Create ("ADDR-GROUP-001: group", Test_Group'Access));
   end Add_Tests;

end Address_Tests;
