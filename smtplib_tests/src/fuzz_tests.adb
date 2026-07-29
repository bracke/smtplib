with Ada.Exceptions;
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Addresses;
with Smtplib.Capabilities;
with Smtplib.Errors;
with Smtplib.Headers;
with Smtplib.Limits;
with Smtplib.Mime;
with Smtplib.Network.Clocks;
with Smtplib.Protocol_Replies;
with Smtplib.Proxies;
with Smtplib.Internal.Codecs.Base64;
with Smtplib.Internal.Codecs.Quoted_Printable;
with Smtplib.Xtext;

with Fuzz_Support;
with Scripted_Servers;

package body Fuzz_Tests is

   use Smtplib;
   package FS renames Fuzz_Support;
   package A renames Smtplib.Addresses;
   package Cap renames Smtplib.Capabilities;
   package Errors renames Smtplib.Errors;
   package H renames Smtplib.Headers;
   package Clk renames Smtplib.Network.Clocks;
   package MIME renames Smtplib.Mime;
   package R renames Smtplib.Protocol_Replies;
   package Proxies renames Smtplib.Proxies;
   package B64 renames Smtplib.Internal.Codecs.Base64;
   package QP renames Smtplib.Internal.Codecs.Quoted_Printable;
   package Xtext renames Smtplib.Xtext;
   package SS renames Scripted_Servers;

   use type R.Parse_Status;
   use type SS.Script;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   --  A volatile sink used to force evaluation of an accessor whose value is not
   --  otherwise inspected (exercising the accessor path) without writing an
   --  always-true assertion the compiler would flag.
   Sink : Natural := 0 with Volatile;

   procedure Touch (S : String) is
   begin
      Sink := Sink + S'Length;
   end Touch;

   procedure Touch (N : Natural) is
   begin
      Sink := Sink + N;
   end Touch;

   procedure Touch (B : Boolean) is
   begin
      Sink := Sink + Boolean'Pos (B);
   end Touch;

   Def : constant Smtplib.Limits.Resource_Limits :=
     Smtplib.Limits.Normal_Submission_Defaults;

   --  Iterations per (seed x prng-seed x mutation-kind). Kept small so the
   --  default suite is fast; a longer campaign raises this (see the testing
   --  guide). The harness is deterministic regardless of the count.
   Default_Rounds : constant := 3;

   ---------------------------------------------------------------------------
   --  The per-target invariant driver
   ---------------------------------------------------------------------------

   --  A parser target: given ANY octet input it must return without raising and
   --  yield a structured result. The Call bodies below assert the target-
   --  specific structured-result properties (consumed within bounds, definite
   --  status, round-trips); Guarded enforces the "never raises" half and records
   --  the reproducer of any escape.
   type Target_Call is access procedure (Data : Octet_Array);

   type Str_Access is access constant String;
   type Seed_Vector is array (Positive range <>) of Str_Access;

   --  Invoke Call on Data; a parser exception is a fuzz failure with a
   --  reproducer, while an AUnit assertion (a violated structured property)
   --  propagates unchanged.
   procedure Guarded (Name : String; Data : Octet_Array; Call : Target_Call) is
   begin
      Call (Data);
   exception
      when AUnit.Assertions.Assertion_Error =>
         raise;
      when E : others =>
         Assert
           (False,
            Name & ": parser raised " & Ada.Exceptions.Exception_Name (E)
            & " on reproducer " & FS.Hex (Data));
   end Guarded;

   --  Run Call over each seed, the raw seed, and every mutation of it under the
   --  fixed PRNG seeds -- deterministic and bounded.
   procedure Run_Target
     (Name       : String;
      Seeds      : Seed_Vector;
      Call       : Target_Call;
      Rounds     : Positive := Default_Rounds;
      Seed_Count : Positive := FS.Prng_Seeds'Length)
   is
   begin
      for Seed of Seeds loop
         declare
            Base : constant Octet_Array := FS.To_Octets (Seed.all);
         begin
            Guarded (Name, Base, Call);
            for Sidx in FS.Prng_Seeds'First .. FS.Prng_Seeds'First + Seed_Count - 1
            loop
               for K in FS.Mutation_Kind loop
                  declare
                     G : FS.Generator := FS.Make_Generator (FS.Prng_Seeds (Sidx));
                  begin
                     for Round in 1 .. Rounds loop
                        declare
                           M : constant Octet_Array := FS.Mutate (Base, K, G);
                        begin
                           Guarded (Name, M, Call);
                        end;
                     end loop;
                  end;
               end loop;
            end loop;
         end;
      end loop;
   end Run_Target;

   ---------------------------------------------------------------------------
   --  Target: the SMTP reply parser (+ enhanced-status parser)
   ---------------------------------------------------------------------------

   procedure Call_Reply (Data : Octet_Array) is
      P : R.Reply_Parser := R.New_Parser (Def);
      C : Natural := 0;
   begin
      if Data'Length > 0 then
         R.Feed (P, Data, C);
         Assert (C <= Data'Length, "reply: consumed within input bounds");
      end if;
      if R.Status (P) = R.Incomplete then
         R.Notify_Closed (P);
      end if;
      case R.Status (P) is
         when R.Complete =>
            declare
               Rep : constant R.Reply := R.Current_Reply (P);
            begin
               Assert (R.Line_Count (Rep) >= 1, "reply: complete has >= 1 line");
               if R.Has_Enhanced_Status (Rep) then
                  declare
                     S   : constant R.Enhanced_Status :=
                       R.Enhanced_Status_Of (Rep);
                     Img : constant String := R.Image (S);
                  begin
                     Assert (Img'Length >= 5, "enh: dotted image d.d.d");
                  end;
               end if;
            end;
         when R.Failed =>
            Assert
              (Errors.Message_Key (R.Failure (P))'Length >= 1,
               "reply: failure carries a structured key");
         when R.Incomplete =>
            null;  --  a clean end of stream with nothing buffered
      end case;
   end Call_Reply;

   ---------------------------------------------------------------------------
   --  Target: the capability parser
   ---------------------------------------------------------------------------

   procedure Call_Capability (Data : Octet_Array) is
      Max_Line : constant := 200;
      Len : constant Natural := Natural'Min (Data'Length, Max_Line);
      San : String (1 .. Len);
   begin
      for I in 1 .. Len loop
         declare
            B : constant Octet := Data (Data'First + I - 1);
         begin
            San (I) := (if B = 0 or else B = 13 or else B = 10 then ' '
                        else Character'Val (Natural (B)));
         end;
      end loop;
      declare
         Text : constant String :=
           "250-" & San & CRLF & "250 END" & CRLF;
         P : R.Reply_Parser := R.New_Parser (Def);
         C : Natural;
      begin
         R.Feed (P, FS.To_Octets (Text), C);
         if R.Status (P) = R.Complete then
            declare
               O : constant Cap.Parse_Outcome :=
                 Cap.Parse (R.Current_Reply (P), Def);
            begin
               if Cap.Is_Success (O) then
                  declare
                     Snap : constant Cap.Capability_Set := Cap.Snapshot (O);
                  begin
                     Assert (Cap.Entry_Count (Snap) <= 128,
                             "cap: entry count is bounded");
                     for I in 1 .. Cap.Entry_Count (Snap) loop
                        Touch (Cap.Entry_Text (Snap, I));
                     end loop;
                     for I in 1 .. Cap.Auth_Mechanism_Count (Snap) loop
                        Touch (Cap.Auth_Mechanism (Snap, I));
                     end loop;
                  end;
               else
                  Assert (Errors.Message_Key (Cap.Error (O))'Length >= 1,
                          "cap: failure carries a key");
               end if;
            end;
         end if;
      end;
   end Call_Capability;

   ---------------------------------------------------------------------------
   --  Target: xtext decode (RFC 3461)
   ---------------------------------------------------------------------------

   procedure Call_Xtext (Data : Octet_Array) is
      S   : constant String := FS.To_Str (Data);
      Enc : constant String := Xtext.Encode (Data);
   begin
      if Xtext.Is_Xtext (S) then
         Assert (Xtext.Decode (S)'Length = Xtext.Decoded_Length (S),
                 "xtext: decoded length matches");
      end if;
      --  Encode always yields valid xtext that round-trips exactly.
      Assert (Xtext.Is_Xtext (Enc), "xtext: encode yields valid xtext");
      Assert (Xtext.Decode (Enc) = Data, "xtext: round-trips exactly");
   end Call_Xtext;

   ---------------------------------------------------------------------------
   --  Target: base64 decode (one-shot + streaming)
   ---------------------------------------------------------------------------

   procedure Call_Base64 (Data : Octet_Array) is
      S   : constant String := FS.To_Str (Data);
      Enc : constant String := B64.Encode (Data);
   begin
      if B64.Is_Valid (S) then
         Assert (B64.Decode (S)'Length = B64.Decoded_Length (S),
                 "base64: decoded length matches");
      end if;
      Assert (B64.Is_Valid (Enc), "base64: encode is valid");
      Assert (B64.Decode (Enc) = Data, "base64: round-trips exactly");
      --  Streaming decode must never over-read a too-small output buffer.
      declare
         Dec     : B64.Decoder_State := B64.New_Decoder;
         Bound   : constant Natural := B64.Update_Output_Bound (Dec, S'Length);
         Out_Buf : Octet_Array (1 .. Natural'Max (Bound, 1));
         Last    : Natural;
         Valid   : Boolean;
      begin
         B64.Update_Decode (Dec, S, Out_Buf, Last);
         Assert (Last <= Out_Buf'Last, "base64: streaming stays in bounds");
         B64.Finish_Decode (Dec, Valid);
      end;
   end Call_Base64;

   ---------------------------------------------------------------------------
   --  Target: quoted-printable decode
   ---------------------------------------------------------------------------

   procedure Call_QP (Data : Octet_Array) is
      S   : constant String := FS.To_Str (Data);
      Enc : constant String := QP.Encode (Data, QP.Binary_Mode);
   begin
      if QP.Is_Valid (S) then
         Assert (QP.Decode (S)'Length = QP.Decoded_Length (S),
                 "qp: decoded length matches");
      end if;
      --  Encoder output obeys the line-length limit and is decodable.
      Assert (QP.Longest_Line (Enc) <= QP.Max_Line, "qp: obeys line limit");
      Assert (QP.Is_Valid (Enc), "qp: encode is valid");
      Touch (Natural (QP.Decode (Enc)'Length));
   end Call_QP;

   ---------------------------------------------------------------------------
   --  Target: address parsers (local part / domain / literal / paths)
   ---------------------------------------------------------------------------

   procedure Call_Address (Data : Octet_Array) is
      S   : constant String := FS.To_Str (Data);
      Opt : constant A.Parse_Options := A.Default_Options;
   begin
      declare
         LR : constant A.Local_Part_Result := A.Parse_Local_Part (S, Opt);
      begin
         if A.Is_Success (LR) then
            Touch (A.Semantic (A.Value (LR)));
         else
            Assert (Errors.Message_Key (A.Error (LR))'Length >= 1, "addr: le");
         end if;
      end;
      declare
         DR : constant A.Domain_Result := A.Parse_Domain (S, Opt);
      begin
         if A.Is_Success (DR) then
            Touch (A.Label_Count (A.Value (DR)));
         else
            Assert (Errors.Message_Key (A.Error (DR))'Length >= 1, "addr: de");
         end if;
      end;
      declare
         LR : constant A.Address_Literal_Result :=
           A.Parse_Address_Literal (S, Opt);
      begin
         if A.Is_Success (LR) then
            Touch (A.Serialize (A.Value (LR)));
         else
            Assert (Errors.Message_Key (A.Error (LR))'Length >= 1, "addr: lit e");
         end if;
      end;
      declare
         MR : constant A.Mailbox_Domain_Result :=
           A.Parse_Mailbox_Domain (S, Opt);
      begin
         if A.Is_Success (MR) then
            Touch (A.Serialize (A.Value (MR)));
         else
            Assert (Errors.Message_Key (A.Error (MR))'Length >= 1, "addr: md e");
         end if;
      end;
      declare
         ER : constant A.Envelope_Mailbox_Result :=
           A.Parse_Envelope_Mailbox (S, Opt);
      begin
         if A.Is_Success (ER) then
            Touch (A.Serialize (A.Value (ER)));
         else
            Assert (Errors.Message_Key (A.Error (ER))'Length >= 1, "addr: mb e");
         end if;
      end;
      declare
         RR : constant A.Reverse_Path_Result := A.Parse_Reverse_Path (S, Opt);
      begin
         if A.Is_Success (RR) then
            Touch (A.Serialize (A.Value (RR)));
         else
            Assert (Errors.Message_Key (A.Error (RR))'Length >= 1, "addr: rp e");
         end if;
      end;
      declare
         FR : constant A.Forward_Path_Result := A.Parse_Forward_Path (S, Opt);
      begin
         if A.Is_Success (FR) then
            Touch (A.Serialize (A.Value (FR)));
         else
            Assert (Errors.Message_Key (A.Error (FR))'Length >= 1, "addr: fp e");
         end if;
      end;
   end Call_Address;

   ---------------------------------------------------------------------------
   --  Target: header value validation (injection detection)
   ---------------------------------------------------------------------------

   procedure Call_Header (Data : Octet_Array) is
      S : constant String := FS.To_Str (Data);
   begin
      declare
         SR : constant H.Semantic_Result := H.Make_Semantic_Text (S);
      begin
         if H.Is_Success (SR) then
            Touch (H.Text (H.Value (SR)));
         else
            Assert (Errors.Message_Key (H.Error (SR))'Length >= 1, "hdr: se");
         end if;
      end;
      declare
         NR : constant H.Name_Result := H.Make_Field_Name (S);
      begin
         if H.Is_Success (NR) then
            Touch (H.Name_Text (H.Value (NR)));
         else
            Assert (Errors.Message_Key (H.Error (NR))'Length >= 1, "hdr: ne");
         end if;
      end;
      declare
         MR : constant H.Message_Id_Result := H.Parse_Message_Id (S);
      begin
         Touch (H.Is_Success (MR));
      end;
   end Call_Header;

   ---------------------------------------------------------------------------
   --  Target: MIME media-type / parameter parsing (incl. RFC 2231 decision)
   ---------------------------------------------------------------------------

   procedure Call_Mime (Data : Octet_Array) is
      S    : constant String := FS.To_Str (Data);
      Half : constant Natural := S'Length / 2;
      Main : constant String :=
        (if Half = 0 then "" else S (S'First .. S'First + Half - 1));
      Sub  : constant String :=
        (if Half >= S'Length then "" else S (S'First + Half .. S'Last));
   begin
      declare
         MR : constant MIME.Media_Result := MIME.Make_Media_Type (Main, Sub);
      begin
         if MIME.Is_Success (MR) then
            Assert (MIME.Main_Type (MIME.Value (MR))'Length >= 1, "mime: media");
         else
            Assert (Errors.Message_Key (MIME.Error (MR))'Length >= 1, "mime: me");
         end if;
      end;
      declare
         PR2 : constant MIME.Parameter_Result :=
           MIME.Make_Parameter (Main, Sub);
      begin
         if MIME.Is_Success (PR2) then
            declare
               P : constant MIME.Content_Parameter := MIME.Value (PR2);
            begin
               Touch (MIME.Parameter_Name (P));
               if MIME.Needs_Extended_Encoding (P) then
                  Touch (MIME.Continuation_Segments (P));
               end if;
            end;
         else
            Assert (Errors.Message_Key (MIME.Error (PR2))'Length >= 1,
                    "mime: param e");
         end if;
      end;
   end Call_Mime;

   ---------------------------------------------------------------------------
   --  Target: the proxy CONNECT / SOCKS5 reply parsers (over a mock connection)
   ---------------------------------------------------------------------------

   procedure Call_Proxy (Data : Octet_Array) is
      Len   : constant Natural := Natural'Min (Data'Length, 480);
      Reply : constant String :=
        FS.To_Str (Data (Data'First .. Data'First + Len - 1));
      Target : constant Proxies.Proxy_Target :=
        Proxies.Domain_Destination ("mail.example.com", 25);
   begin
      declare
         C : aliased SS.Scripted_Connection;
         Script : constant SS.Script :=
           SS.Empty_Script & SS.Speak (Reply) & SS.Hang_Up;
         Settings : constant Proxies.Proxy_Settings :=
           Proxies.Make_Proxy_Settings
             (Proxies.Http_Connect, "proxy.example", 8_080);
         Ctx : Clk.Operation_Context;
         Tr  : Proxies.Tunnel_Result;
      begin
         SS.Open (C, Script);
         Proxies.Http_Connect_Tunnel (C, Settings, Target, Ctx, Tr);
         if not Proxies.Is_Established (Tr) then
            Assert (Errors.Message_Key (Proxies.Error (Tr))'Length >= 1,
                    "proxy: CONNECT failure carries a key");
         end if;
      end;
      declare
         C : aliased SS.Scripted_Connection;
         Script : constant SS.Script :=
           SS.Empty_Script & SS.Speak (Reply) & SS.Hang_Up;
         Settings : constant Proxies.Proxy_Settings :=
           Proxies.Make_Proxy_Settings
             (Proxies.Socks5, "proxy.example", 1_080);
         Ctx : Clk.Operation_Context;
         Tr  : Proxies.Tunnel_Result;
      begin
         SS.Open (C, Script);
         Proxies.Socks5_Tunnel (C, Settings, Target, Ctx, Tr);
         if not Proxies.Is_Established (Tr) then
            Assert (Errors.Message_Key (Proxies.Error (Tr))'Length >= 1,
                    "proxy: SOCKS5 failure carries a key");
         end if;
      end;
   end Call_Proxy;

   ---------------------------------------------------------------------------
   --  Seed corpora (recorded in tests/fixtures/hostile/fuzz_seeds.md)
   ---------------------------------------------------------------------------

   R1 : aliased constant String := "250 OK";
   R2 : aliased constant String :=
     "250-mail.example.com Hello" & CRLF & "250 SIZE 1000000";
   R3 : aliased constant String := "550 5.7.1 Access denied";
   R4 : aliased constant String := "421 shutting down";
   R5 : aliased constant String := "334 ";
   R6 : aliased constant String := "250-A" & CRLF & "251 B";
   Reply_Seeds : constant Seed_Vector :=
     [R1'Access, R2'Access, R3'Access, R4'Access, R5'Access, R6'Access];

   C1 : aliased constant String := "SIZE 1000000";
   C2 : aliased constant String := "AUTH PLAIN LOGIN SCRAM-SHA-256";
   C3 : aliased constant String := "STARTTLS";
   C4 : aliased constant String := "PIPELINING";
   C5 : aliased constant String := "8BITMIME CHUNKING BINARYMIME";
   C6 : aliased constant String := "X-UNKNOWN token=value";
   Cap_Seeds : constant Seed_Vector :=
     [C1'Access, C2'Access, C3'Access, C4'Access, C5'Access, C6'Access];

   X1 : aliased constant String := "hello";
   X2 : aliased constant String := "a+2Bb+3Dc";
   X3 : aliased constant String := "rfc822;user@example.com";
   Xtext_Seeds : constant Seed_Vector := [X1'Access, X2'Access, X3'Access];

   B1 : aliased constant String := "aGVsbG8=";
   B2 : aliased constant String := "";
   B3 : aliased constant String := "TWFueSBoYW5kcyBtYWtlIGxpZ2h0IHdvcms=";
   B4 : aliased constant String := "====";
   Base64_Seeds : constant Seed_Vector :=
     [B1'Access, B2'Access, B3'Access, B4'Access];

   Q1 : aliased constant String := "Hello=20World";
   Q2 : aliased constant String := "=E2=82=AC soft=" & CRLF & "wrap";
   Q3 : aliased constant String := "plain text";
   QP_Seeds : constant Seed_Vector := [Q1'Access, Q2'Access, Q3'Access];

   A1 : aliased constant String := "user@example.com";
   A2 : aliased constant String := "<bob@[192.0.2.1]>";
   A3 : aliased constant String := """quoted local""@example.org";
   A4 : aliased constant String := "<>";
   A5 : aliased constant String := "a.b.c@sub.example.com";
   Addr_Seeds : constant Seed_Vector :=
     [A1'Access, A2'Access, A3'Access, A4'Access, A5'Access];

   Hd1 : aliased constant String := "A normal subject";
   Hd2 : aliased constant String := "Subject";
   Hd3 : aliased constant String := "<abc@example.com>";
   HdSeeds : constant Seed_Vector := [Hd1'Access, Hd2'Access, Hd3'Access];

   M1 : aliased constant String := "textplain";
   M2 : aliased constant String := "name=file.txt";
   M3 : aliased constant String := "application octet-stream";
   Mime_Seeds : constant Seed_Vector := [M1'Access, M2'Access, M3'Access];

   P1 : aliased constant String := "HTTP/1.1 200 Connection established" & CRLF & CRLF;
   P2 : aliased constant String := "HTTP/1.1 407 Proxy Auth Required" & CRLF & CRLF;
   P3 : aliased constant String :=
     Character'Val (5) & Character'Val (0) & Character'Val (0)
     & Character'Val (1) & "aaaa" & Character'Val (0) & Character'Val (25);
   Proxy_Seeds : constant Seed_Vector := [P1'Access, P2'Access, P3'Access];

   ---------------------------------------------------------------------------
   --  Tests
   ---------------------------------------------------------------------------

   procedure Test_Fuzz_Reply (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Run_Target ("FUZZ-REPLY", Reply_Seeds, Call_Reply'Access);
   end Test_Fuzz_Reply;

   procedure Test_Fuzz_Capability (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Run_Target ("FUZZ-CAP", Cap_Seeds, Call_Capability'Access);
   end Test_Fuzz_Capability;

   procedure Test_Fuzz_Xtext (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Run_Target ("FUZZ-XTEXT", Xtext_Seeds, Call_Xtext'Access);
   end Test_Fuzz_Xtext;

   procedure Test_Fuzz_Base64 (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Run_Target ("FUZZ-B64", Base64_Seeds, Call_Base64'Access);
   end Test_Fuzz_Base64;

   procedure Test_Fuzz_QP (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Run_Target ("FUZZ-QP", QP_Seeds, Call_QP'Access);
   end Test_Fuzz_QP;

   procedure Test_Fuzz_Address (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Run_Target ("FUZZ-ADDR", Addr_Seeds, Call_Address'Access);
   end Test_Fuzz_Address;

   procedure Test_Fuzz_Header (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Run_Target ("FUZZ-HDR", HdSeeds, Call_Header'Access);
   end Test_Fuzz_Header;

   procedure Test_Fuzz_Mime (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Run_Target ("FUZZ-MIME", Mime_Seeds, Call_Mime'Access);
   end Test_Fuzz_Mime;

   procedure Test_Fuzz_Proxy (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      --  The proxy target drives a full mock connection per input, so it runs a
      --  reduced campaign (fewer PRNG seeds, fewer rounds) yet still deterministic.
      Run_Target
        ("FUZZ-PROXY", Proxy_Seeds, Call_Proxy'Access,
         Rounds => 2, Seed_Count => 4);
   end Test_Fuzz_Proxy;

   ---------------------------------------------------------------------------
   --  FUZZ-MIN-001: the minimization helper shrinks to a minimal reproducer
   ---------------------------------------------------------------------------

   --  A synthetic property: the input still contains a 0xFF octet. Minimize must
   --  shrink any input carrying one down to exactly that single octet.
   function Has_FF (Data : Octet_Array) return Boolean is
   begin
      for B of Data loop
         if B = 16#FF# then
            return True;
         end if;
      end loop;
      return False;
   end Has_FF;

   procedure Test_Fuzz_Minimize (T : in out Fixture) is
      pragma Unreferenced (T);
      Input : constant Octet_Array :=
        [16#41#, 16#42#, 16#FF#, 16#43#, 16#44#, 16#45#];
      Min   : constant Octet_Array := FS.Minimize (Input, Has_FF'Access);
   begin
      Assert (Min'Length = 1, "minimize: shrinks to the minimal reproducer");
      Assert (Min (Min'First) = 16#FF#, "minimize: keeps the triggering octet");
      --  A non-triggering input is returned unchanged.
      declare
         Clean : constant Octet_Array := [16#41#, 16#42#, 16#43#];
         Same  : constant Octet_Array := FS.Minimize (Clean, Has_FF'Access);
      begin
         Assert (Same = Clean, "minimize: unchanged when property never holds");
      end;
   end Test_Fuzz_Minimize;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("FUZZ-REPLY-001: reply parser never raises",
         Test_Fuzz_Reply'Access));
      Suite.Add_Test
        (Caller.Create ("FUZZ-CAP-001: capability parser never raises",
         Test_Fuzz_Capability'Access));
      Suite.Add_Test
        (Caller.Create ("FUZZ-XTEXT-001: xtext decode never raises + round-trip",
         Test_Fuzz_Xtext'Access));
      Suite.Add_Test
        (Caller.Create ("FUZZ-B64-001: base64 decode never raises + round-trip",
         Test_Fuzz_Base64'Access));
      Suite.Add_Test
        (Caller.Create ("FUZZ-QP-001: quoted-printable decode never raises",
         Test_Fuzz_QP'Access));
      Suite.Add_Test
        (Caller.Create ("FUZZ-ADDR-001: address parsers never raise",
         Test_Fuzz_Address'Access));
      Suite.Add_Test
        (Caller.Create ("FUZZ-HDR-001: header value validation never raises",
         Test_Fuzz_Header'Access));
      Suite.Add_Test
        (Caller.Create ("FUZZ-MIME-001: media-type/parameter + RFC 2231",
         Test_Fuzz_Mime'Access));
      Suite.Add_Test
        (Caller.Create ("FUZZ-PROXY-001: CONNECT/SOCKS5 reply parsers",
         Test_Fuzz_Proxy'Access));
      Suite.Add_Test
        (Caller.Create ("FUZZ-MIN-001: minimization shrinks to a reproducer",
         Test_Fuzz_Minimize'Access));
   end Add_Tests;

end Fuzz_Tests;
