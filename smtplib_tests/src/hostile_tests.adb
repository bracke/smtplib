with Ada.Strings.Fixed;
with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Addresses;
with Smtplib.Authentication;
with Smtplib.Capabilities;
with Smtplib.Envelopes;
with Smtplib.Errors;
with Smtplib.Extensions;
with Smtplib.Limits;
with Smtplib.Message_Sources.Memory;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Protocol_Replies;
with Smtplib.Results;
with Smtplib.Serialization;
with Smtplib.Sessions;
with Smtplib.Tls;
with Smtplib.Transactions;

with Scripted_Servers;
with Stack_Support;
with Tls_Doubles;

package body Hostile_Tests is

   use Smtplib;
   package A renames Smtplib.Addresses;
   package Auth renames Smtplib.Authentication;
   package Caps renames Smtplib.Capabilities;
   package Env renames Smtplib.Envelopes;
   package Errors renames Smtplib.Errors;
   package Ext renames Smtplib.Extensions;
   package Clk renames Smtplib.Network.Clocks;
   package Mem renames Smtplib.Message_Sources.Memory;
   package Net renames Smtplib.Network;
   package R renames Smtplib.Protocol_Replies;
   package Results renames Smtplib.Results;
   package Ser renames Smtplib.Serialization;
   package Sess renames Smtplib.Sessions;
   package Tls renames Smtplib.Tls;
   package Txn renames Smtplib.Transactions;
   package SS renames Scripted_Servers;
   package Sup renames Stack_Support;
   package TD renames Tls_Doubles;

   use type R.Parse_Status;
   use type Auth.Auth_Outcome;
   use type Txn.Delivery_Outcome;
   use type Txn.Content_Boundary;
   use type Sess.Open_Phase;
   use type SS.Script;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   Def : constant Smtplib.Limits.Resource_Limits :=
     Smtplib.Limits.Normal_Submission_Defaults;

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   function Rpath (S : String) return A.Reverse_Path is
     (A.Value (A.Parse_Reverse_Path (S)));
   function Fpath (S : String) return A.Forward_Path is
     (A.Value (A.Parse_Forward_Path (S)));

   function One_Recipient return Env.Envelope is
      E  : Env.Envelope := Env.Create_Envelope (Rpath ("<alice@example.com>"));
      AR : constant Env.Add_Result :=
        Env.Add_Recipient (E, Fpath ("<bob@example.com>"));
   begin
      E := Env.Value (AR);
      return E;
   end One_Recipient;

   --  Whether a structured error (or any of its causes) mentions Needle. Used to
   --  prove no secret is disclosed in an auth failure.
   function Mentions (E : Errors.Error; Needle : String) return Boolean is
      use Ada.Strings.Fixed;
      function Has (Hay : String) return Boolean is
        (Needle'Length > 0 and then Index (Hay, Needle) /= 0);
   begin
      if Has (Errors.Message_Key (E)) then
         return True;
      end if;
      if Errors.Has_Context (E) and then Has (Errors.Context (E)) then
         return True;
      end if;
      for I in 1 .. Errors.Argument_Count (E) loop
         if Has (Errors.Argument_Name (E, I))
           or else Has (Errors.Argument_Value (E, I))
         then
            return True;
         end if;
      end loop;
      for I in 1 .. Errors.Cause_Depth (E) loop
         declare
            Cs : constant Errors.Error := Errors.Cause (E, I);
         begin
            if Has (Errors.Message_Key (Cs)) then
               return True;
            end if;
            for J in 1 .. Errors.Argument_Count (Cs) loop
               if Has (Errors.Argument_Name (Cs, J))
                 or else Has (Errors.Argument_Value (Cs, J))
               then
                  return True;
               end if;
            end loop;
         end;
      end loop;
      return False;
   end Mentions;

   ---------------------------------------------------------------------------
   --  Auth doubles
   ---------------------------------------------------------------------------

   Secret_Needle : constant String := "s3cret-NEEDLE-9f2a";

   type Pw_Provider is limited new Auth.Credential_Provider with null record;
   overriding procedure Provide
     (Provider : in out Pw_Provider;
      Request  : Auth.Credential_Request;
      Cred     : in out Auth.Credentials;
      Status   : out Auth.Provision_Status);
   overriding procedure Provide
     (Provider : in out Pw_Provider;
      Request  : Auth.Credential_Request;
      Cred     : in out Auth.Credentials;
      Status   : out Auth.Provision_Status)
   is
      pragma Unreferenced (Provider, Request);
   begin
      Auth.Set_Username (Cred, "alice");
      Auth.Set_Password (Cred, Secret_Needle);
      Status := Auth.Credentials_Provided;
   end Provide;

   type Zero_Random is limited new Ext.Random_Source with null record;
   overriding procedure Fill
     (Source : in out Zero_Random; Buffer : out Octet_Array);
   overriding procedure Fill
     (Source : in out Zero_Random; Buffer : out Octet_Array)
   is
      pragma Unreferenced (Source);
   begin
      Buffer := [others => 0];
   end Fill;

   ---------------------------------------------------------------------------
   --  HOSTILE-GREETING-001: incomplete greeting (closes mid-220)
   ---------------------------------------------------------------------------

   procedure Test_Incomplete_Greeting (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak ("220 mail.example.com par")     --  no CRLF: truncated
        & SS.Hang_Up
        & SS.On_Command (SS.Prefix ("EHLO"), SS.Line (250, "unreachable"));
   begin
      Sup.Open_Ready (C, Rslv, Cnr, S, Script, Open_R);
      Assert (not Sess.Is_Open (Open_R), "incomplete greeting fails the open");
      Assert (Sess.Reached_Phase (Open_R) = Sess.Phase_Greeting,
              "failure attributed to the greeting phase");
      Assert (Sess.Reusability (Open_R) = Must_Reconnect,
              "a truncated greeting requires a reconnect");
      Assert (not Sess.Is_Open (S), "no session leaks open");
      Assert (SS.Is_Closed (C), "the connection is closed");
      Assert (SS.Steps_Remaining (C) = 1, "EHLO never sent after a dead greeting");
   end Test_Incomplete_Greeting;

   ---------------------------------------------------------------------------
   --  HOSTILE-MULTILINE-001: over-long multiline reply -> bounded rejection
   ---------------------------------------------------------------------------

   procedure Test_Overlong_Multiline (T : in out Fixture) is
      pragma Unreferenced (T);
      L : Smtplib.Limits.Resource_Limits := Def;
   begin
      L.Max_Reply_Line_Count := 3;
      declare
         P : R.Reply_Parser := R.New_Parser (L);
         C : Natural;
         Flood : constant String :=
           "250-a" & CRLF & "250-b" & CRLF & "250-c" & CRLF
           & "250-d" & CRLF & "250-e" & CRLF & "250 f" & CRLF;
      begin
         R.Feed (P, Bytes (Flood), C);
         Assert (R.Status (P) = R.Failed,
                 "more continuation lines than the limit is rejected");
         Assert (Errors.Message_Key (R.Failure (P)) =
                 "smtplib.smtp.reply-too-large",
                 "bounded: rejected as too-large, never grown");
         Assert (C <= Bytes (Flood)'Length, "consumed within input bounds");
      end;
   end Test_Overlong_Multiline;

   ---------------------------------------------------------------------------
   --  HOSTILE-CAP-001: oversized capability line / count -> bounded
   ---------------------------------------------------------------------------

   procedure Test_Oversized_Capabilities (T : in out Fixture) is
      pragma Unreferenced (T);
      L : Smtplib.Limits.Resource_Limits := Def;
      Ehlo : constant String :=
        SS.Cont (250, "mail Hello")
        & SS.Cont (250, "AAAA") & SS.Cont (250, "BBBB")
        & SS.Cont (250, "CCCC") & SS.Cont (250, "DDDD")
        & SS.Cont (250, "EEEE") & SS.Cont (250, [1 .. 400 => 'X'])
        & SS.Line (250, "FFFF");
      P : R.Reply_Parser := R.New_Parser (L);
      Cn : Natural;
   begin
      L.Max_Capability_Count := 2;
      L.Max_Capability_Line_Size := 8;
      R.Feed (P, Bytes (Ehlo), Cn);
      Assert (R.Status (P) = R.Complete, "the EHLO reply itself parses");
      declare
         O : constant Caps.Parse_Outcome := Caps.Parse (R.Current_Reply (P), L);
      begin
         --  Over-limit lines are dropped (with a warning), never grown.
         Assert (Caps.Is_Success (O), "oversized capabilities parse leniently");
         Assert (Caps.Entry_Count (Caps.Snapshot (O)) <= 64,
                 "bounded: entry count stays within storage");
         Assert (Results.Length (Caps.Warnings (O)) >= 1,
                 "a warning records the bounded drop");
      end;
   end Test_Oversized_Capabilities;

   ---------------------------------------------------------------------------
   --  HOSTILE-AUTH-001: a 334 challenge loop is bounded and aborts
   ---------------------------------------------------------------------------

   procedure Test_Auth_Challenge_Loop (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Prov : aliased Pw_Provider;
      Rnd  : aliased Zero_Random;
      AR   : Auth.Auth_Result;
      Server : constant Caps.Capability_Set :=
        Sup.Make_Caps (SS.Cont (250, "mail Hello") & SS.Line (250, "AUTH LOGIN"));
      L    : constant Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Conservative_Defaults;   --  Max_Auth_Challenge_Count = 8
      --  The server answers every client line with yet another 334 challenge.
      Loop_334 : constant SS.Step := SS.Expect_Response (SS.Line (334, "AAAA"));
      Script : SS.Script :=
        SS.Empty_Script
        & SS.On_Command (SS.Prefix ("AUTH LOGIN"), SS.Line (334, "VXNlcjo="));
   begin
      for I in 1 .. 20 loop
         Script := Script & Loop_334;
      end loop;
      Script := Script & SS.Hang_Up;
      SS.Open (C, Script);
      declare
         Ctx : constant Clk.Operation_Context := Clk.Make_Context (Limits => L);
      begin
         Auth.Authenticate
           (Conn        => C,
            Provider    => Prov,
            Server      => Server,
            Policy      => Auth.Require_Mechanism (Auth.Mech_Login),
            Server_Host => "mail.example.com",
            Tls_Active  => True,
            Random      => Rnd,
            Context     => Ctx,
            Result      => AR);
      end;
      Assert (not Auth.Is_Authenticated (AR),
              "a 334 loop never yields authentication");
      Assert (Auth.Outcome (AR) in Auth.Rejected | Auth.Protocol_Failure,
              "the loop is aborted as a bounded failure, not a hang");
      --  Bounded: the engine stopped well before the script's 20 rounds.
      Assert (SS.Auth_Response_Count (C) <= Natural (L.Max_Auth_Challenge_Count) + 1,
              "the challenge loop is bounded by the limit");
      Assert (not Mentions (Auth.Error (AR), Secret_Needle),
              "no secret disclosed in the auth error");
   end Test_Auth_Challenge_Loop;

   ---------------------------------------------------------------------------
   --  HOSTILE-AUTH-002: a challenge over the size limit aborts, no secret leak
   ---------------------------------------------------------------------------

   procedure Test_Huge_Challenge (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Prov : aliased Pw_Provider;
      Rnd  : aliased Zero_Random;
      AR   : Auth.Auth_Result;
      Server : constant Caps.Capability_Set :=
        Sup.Make_Caps (SS.Cont (250, "mail Hello") & SS.Line (250, "AUTH LOGIN"));
      L    : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Conservative_Defaults;
      Script : constant SS.Script :=
        SS.Empty_Script
        --  The very first challenge decodes to more octets than the limit allows.
        & SS.On_Command (SS.Prefix ("AUTH LOGIN"),
                         SS.Line (334, "QUJDREVGR0g="))   --  "ABCDEFGH", 8 octets
        & SS.Hang_Up;
   begin
      L.Max_Auth_Challenge_Size := 2;
      SS.Open (C, Script);
      declare
         Ctx : constant Clk.Operation_Context := Clk.Make_Context (Limits => L);
      begin
         Auth.Authenticate
           (Conn        => C,
            Provider    => Prov,
            Server      => Server,
            Policy      => Auth.Require_Mechanism (Auth.Mech_Login),
            Server_Host => "mail.example.com",
            Tls_Active  => True,
            Random      => Rnd,
            Context     => Ctx,
            Result      => AR);
      end;
      Assert (not Auth.Is_Authenticated (AR), "an over-size challenge is refused");
      Assert (Auth.Outcome (AR) = Auth.Protocol_Failure,
              "the outcome is a bounded protocol failure");
      Assert (not Auth.Session_Reusable (AR), "the session is not reusable");
      Assert (not Mentions (Auth.Error (AR), Secret_Needle),
              "no secret disclosed in the auth error");
   end Test_Huge_Challenge;

   ---------------------------------------------------------------------------
   --  HOSTILE-SLOW-001: fragmented + clock-driven greeting, deadline fires
   ---------------------------------------------------------------------------

   procedure Test_Slow_Io_Deadline (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
      --  The greeting is fragmented and each fragment is released far in the
      --  future; the clock never advances, so no fragment ever becomes readable.
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ready"),
                    Fragments => 3, Delay_By => 100.0)
        & SS.On_Command (SS.Prefix ("EHLO"), SS.Line (250, "unreachable"));
   begin
      Sup.Open_Ready (C, Rslv, Cnr, S, Script, Open_R);
      Assert (not Sess.Is_Open (Open_R), "a stalled greeting fails the open");
      Assert (Sess.Reached_Phase (Open_R) = Sess.Phase_Greeting,
              "the stall is attributed to the greeting phase");
      Assert (Sess.Reusability (Open_R) = Must_Reconnect,
              "a timed-out open must reconnect");
      Assert (not Sess.Is_Open (S), "no session leaks open");
   end Test_Slow_Io_Deadline;

   ---------------------------------------------------------------------------
   --  HOSTILE-TERM-001: close after the DATA terminator -> Unknown, closed
   ---------------------------------------------------------------------------

   procedure Test_Close_After_Data_Terminator (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
      Ctx    : Clk.Operation_Context;
      Plan   : constant Ser.Serialization_Plan := Sup.Text_Plan;
      Envl   : constant Env.Envelope := One_Recipient;
      Body_Bytes : aliased constant Octet_Array := Bytes ("Body" & CRLF);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR     : Txn.Transaction_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Sup.Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        --  Accept the body but drop the connection before the final reply.
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "go"), "",
                      Then_Close => True);
      PO : constant Txn.Prepare_Outcome :=
        Txn.Prepare (Sup.Make_Caps (Sup.Ehlo_Reply), Envl, Plan);
   begin
      Sup.Open_Ready (C, Rslv, Cnr, S, Script, Open_R);
      Assert (Sess.Is_Open (Open_R), "session opened");
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      Assert (Txn.Content_Sent (TR), "content (with terminator) was sent");
      Assert (Txn.Boundary (TR) = Txn.Boundary_Terminator_Complete,
              "the terminator was fully written");
      Assert (Txn.Confidence (TR) = Txn.Outcome_Unknown,
              "close after the terminator => Unknown");
      Assert (Txn.Confidence (TR) /= Txn.Outcome_Accepted, "never Accepted");
      Assert (Txn.Confidence (TR) /= Txn.Outcome_Not_Accepted_Transient
              and then Txn.Confidence (TR) /= Txn.Outcome_Not_Accepted_Permanent,
              "never Not_Accepted");
      Assert (Txn.Advises_Reconnect (TR),
              "close-on-uncertainty: an Unknown outcome forces a reconnect");
   end Test_Close_After_Data_Terminator;

   ---------------------------------------------------------------------------
   --  HOSTILE-TERM-002: close after BDAT LAST -> Unknown
   ---------------------------------------------------------------------------

   procedure Test_Close_After_Bdat_Last (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Rslv   : aliased Sup.Fixed_Resolver;
      Cnr    : aliased Sup.Fixed_Connector;
      S      : Sess.Session;
      Open_R : Sess.Open_Result;
      Ctx    : Clk.Operation_Context;
      Plan   : constant Ser.Serialization_Plan := Sup.Binary_Plan;
      Envl   : constant Env.Envelope := One_Recipient;
      Payload : constant String :=
        Character'Val (0) & Character'Val (255) & "bin";
      Body_Bytes : aliased constant Octet_Array := Bytes (Payload);
      Source : Mem.Memory_Source (Body_Bytes'Access);
      TR     : Txn.Transaction_Result;
      Ehlo   : constant String := Sup.Ehlo_Reply (Chunking => True);
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        --  Read the LAST chunk fully, then drop the connection before replying.
        & SS.On_Bdat (SS.Prefix ("BDAT"), Then_Close => True);
      PO : constant Txn.Prepare_Outcome :=
        Txn.Prepare (Sup.Make_Caps (Ehlo), Envl, Plan);
   begin
      Sup.Open_Ready (C, Rslv, Cnr, S, Script, Open_R);
      Assert (Sess.Is_Open (Open_R), "session opened");
      Assert (Txn.Uses_Bdat (Txn.Value (PO)), "BDAT prepared");
      Txn.Execute (S, Txn.Value (PO), Envl, Source, Ctx, TR);

      Assert (Txn.Confidence (TR) = Txn.Outcome_Unknown,
              "close after BDAT LAST => Unknown");
      Assert (Txn.Confidence (TR) /= Txn.Outcome_Accepted, "never Accepted");
      Assert (Txn.Advises_Reconnect (TR), "an Unknown BDAT outcome reconnects");
   end Test_Close_After_Bdat_Last;

   ---------------------------------------------------------------------------
   --  HOSTILE-UTF8-001: invalid UTF-8 in reply text is handled, no crash
   ---------------------------------------------------------------------------

   procedure Test_Bad_Utf8_Reply (T : in out Fixture) is
      pragma Unreferenced (T);
      P : R.Reply_Parser := R.New_Parser (Def);
      C : Natural;
      --  0xC3 0x28 is an invalid UTF-8 sequence.
      Reply : constant String :=
        "250 ok " & Character'Val (16#C3#) & Character'Val (16#28#) & CRLF;
   begin
      R.Feed (P, Bytes (Reply), C);
      Assert (R.Status (P) = R.Complete,
              "reply text is octets: invalid UTF-8 does not fail the parse");
      Assert (R.Code (R.Current_Reply (P)) = 250,
              "the protocol decision rests on the code, not the text");
   end Test_Bad_Utf8_Reply;

   ---------------------------------------------------------------------------
   --  HOSTILE-CODES-001: inconsistent multiline codes are strictly rejected
   ---------------------------------------------------------------------------

   procedure Test_Inconsistent_Codes (T : in out Fixture) is
      pragma Unreferenced (T);
      P : R.Reply_Parser := R.New_Parser (Def, Mode => R.Strict);
      C : Natural;
   begin
      R.Feed (P, Bytes ("250-first" & CRLF & "251 second" & CRLF), C);
      Assert (R.Status (P) = R.Failed, "a code mismatch is rejected in Strict");
      Assert (Errors.Message_Key (R.Failure (P)) =
              "smtplib.smtp.reply-inconsistent-code",
              "the failure names the inconsistency");
   end Test_Inconsistent_Codes;

   ---------------------------------------------------------------------------
   --  HOSTILE-STARTTLS-001: pre-TLS plaintext capabilities never survive the
   --  STARTTLS boundary (post-TLS caps stand)
   ---------------------------------------------------------------------------

   procedure Test_Plaintext_After_Starttls (T : in out Fixture) is
      pragma Unreferenced (T);
      C    : aliased SS.Scripted_Connection;
      Rslv : aliased Sup.Fixed_Resolver;
      Cnr  : aliased Sup.Fixed_Connector;
      Bk   : aliased TD.Scripted_Tls_Backend;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R : Sess.Open_Result;
      --  The pre-TLS EHLO advertises a distinctive, plaintext-only keyword that
      --  must NOT be visible after the encrypted re-negotiation.
      Pre_Ehlo : constant String :=
        SS.Cont (250, "mail Hello") & SS.Cont (250, "STARTTLS")
        & SS.Line (250, "XPLAINTEXTONLY");
      Post_Ehlo : constant String :=
        SS.Cont (250, "mail Hello") & SS.Line (250, "AUTH PLAIN");
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Pre_Ehlo)
        & SS.On_Command (SS.Prefix ("STARTTLS"), SS.Line (220, "Go ahead"))
        & SS.On_Command (SS.Prefix ("EHLO"), Post_Ehlo);
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      TD.Configure (Bk, TD.As_Reference (C'Access), TD.Succeed,
                    Tls.Make_Metadata (Tls.Tls_1_3, Cipher => "TLS_AES"));
      Sess.Open
        (Sess     => S,
         Config   =>
           Sess.Make_Config
             (Net.Make_Endpoint ("mail.example.com", 587, Net.Starttls,
                                 "client.example", "mail.example.com"),
              Starttls => Tls.Required),
         Backends => Sess.Make_Backends (Rslv'Access, Cnr'Access, Bk'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (Sess.Is_Open (Open_R), "STARTTLS open succeeds");
      Assert (Sess.Tls_Active (S), "TLS is active");
      Assert (Caps.Is_Post_Tls (Sess.Capabilities (S)),
              "the post-TLS capability snapshot is in force");
      declare
         Snap  : constant Caps.Capability_Set := Sess.Capabilities (S);
         Found : Boolean := False;
      begin
         for I in 1 .. Caps.Entry_Count (Snap) loop
            declare
               Txt : constant String := Caps.Entry_Text (Snap, I);
            begin
               if Txt'Length >= 7
                 and then Txt (Txt'First .. Txt'First + 6) = "XPLAINT"
               then
                  Found := True;
               end if;
            end;
         end loop;
         Assert (not Found,
                 "pre-TLS plaintext capabilities never survive the boundary");
      end;
   end Test_Plaintext_After_Starttls;

   ---------------------------------------------------------------------------
   --  HOSTILE-UNSOLICITED-001: an unsolicited following reply is never merged
   --  into the current one (framing is strictly one reply at a time)
   ---------------------------------------------------------------------------

   procedure Test_Unsolicited_Not_Misattributed (T : in out Fixture) is
      pragma Unreferenced (T);
      P   : R.Reply_Parser := R.New_Parser (Def);
      Buf : constant Octet_Array :=
        Bytes ("220 greeting" & CRLF & "250 unsolicited" & CRLF);
      First_Len : constant Natural := 14;   --  "220 greeting\r\n"
      C : Natural;
   begin
      R.Feed (P, Buf, C);
      Assert (R.Status (P) = R.Complete, "the first reply completes");
      Assert (C = First_Len,
              "only the first reply is consumed; the unsolicited one is left");
      Assert (R.Code (R.Current_Reply (P)) = 220,
              "the current reply is the greeting, not the unsolicited line");
   end Test_Unsolicited_Not_Misattributed;

   ---------------------------------------------------------------------------
   --  HOSTILE-FLOOD-001: a flood of replies in one read is parsed one at a
   --  time, bounded (never merged, never unbounded)
   ---------------------------------------------------------------------------

   procedure Test_Reply_Flood (T : in out Fixture) is
      pragma Unreferenced (T);
      Count : constant := 32;
      Flood : String (1 .. Count * 8);
      P     : R.Reply_Parser := R.New_Parser (Def);
      Total : Natural := 0;
      Parsed : Natural := 0;
   begin
      for I in 1 .. Count loop
         Flood ((I - 1) * 8 + 1 .. I * 8) := "250 ok" & CRLF;
      end loop;
      declare
         Buf : constant Octet_Array := Bytes (Flood);
         Pos : Natural := Buf'First;
      begin
         --  Parse exactly Count replies, one per Feed/Reset, bounded by Count.
         while Pos <= Buf'Last and then Parsed < Count + 1 loop
            declare
               Consumed : Natural;
            begin
               R.Feed (P, Buf (Pos .. Buf'Last), Consumed);
               exit when R.Status (P) /= R.Complete;
               Parsed := Parsed + 1;
               Total := Total + Consumed;
               Pos := Pos + Consumed;
               R.Reset (P);
            end;
         end loop;
         Assert (Parsed = Count, "every reply parsed, one at a time");
         Assert (Total = Buf'Length, "exactly the flood consumed, no more");
      end;
   end Test_Reply_Flood;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("HOSTILE-GREETING-001: incomplete greeting",
         Test_Incomplete_Greeting'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-MULTILINE-001: over-long multiline bounded",
         Test_Overlong_Multiline'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-CAP-001: oversized capabilities bounded",
         Test_Oversized_Capabilities'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-AUTH-001: 334 challenge loop bounded",
         Test_Auth_Challenge_Loop'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-AUTH-002: over-size challenge aborts",
         Test_Huge_Challenge'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-SLOW-001: fragmented greeting, deadline fires",
         Test_Slow_Io_Deadline'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-TERM-001: close after DATA terminator=>Unknown",
         Test_Close_After_Data_Terminator'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-TERM-002: close after BDAT LAST => Unknown",
         Test_Close_After_Bdat_Last'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-UTF8-001: invalid UTF-8 reply text handled",
         Test_Bad_Utf8_Reply'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-CODES-001: inconsistent codes strict reject",
         Test_Inconsistent_Codes'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-STARTTLS-001: no plaintext caps past STARTTLS",
         Test_Plaintext_After_Starttls'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-UNSOLICITED-001: unsolicited reply not merged",
         Test_Unsolicited_Not_Misattributed'Access));
      Suite.Add_Test
        (Caller.Create ("HOSTILE-FLOOD-001: reply flood parsed one at a time",
         Test_Reply_Flood'Access));
   end Add_Tests;

end Hostile_Tests;
