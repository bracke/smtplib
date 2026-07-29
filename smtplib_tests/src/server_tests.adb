with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Limits;
with Smtplib.Network.Connections;
with Smtplib.Protocol_Replies;

with Scripted_Servers;

package body Server_Tests is

   use Smtplib;
   package Conns renames Smtplib.Network.Connections;
   package R renames Smtplib.Protocol_Replies;
   package SS renames Scripted_Servers;

   use type Conns.Read_Status;
   use type Conns.Write_Status;
   use type R.Parse_Status;
   use type SS.Script;

   Def : constant Smtplib.Limits.Resource_Limits :=
     Smtplib.Limits.Conservative_Defaults;

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   --  Write a command line to the connection and assert the whole slice went.
   procedure Send (C : in out SS.Scripted_Connection; Text : String) is
      WR : Conns.Write_Result;
   begin
      C.Write_All (Bytes (Text), WR);
      Assert (WR.Status = Conns.Fully_Written, "send: " & Text (Text'First ..
              Integer'Min (Text'Last, Text'First + 3)));
   end Send;

   --  Read from the connection into the parser until it leaves Incomplete or the
   --  stream ends; on end-of-stream, notify the parser so a mid-reply closure
   --  becomes an incomplete failure.
   procedure Drive_Reply
     (C      : in out SS.Scripted_Connection;
      Parser : in out R.Reply_Parser;
      Status : out R.Parse_Status)
   is
      Buf      : Octet_Array (1 .. 64);
      Last     : Natural;
      RS       : Conns.Read_Status;
      Consumed : Natural;
   begin
      while R.Status (Parser) = R.Incomplete loop
         C.Read (Buf, Last, RS);
         case RS is
            when Conns.Received =>
               R.Feed (Parser, Buf (Buf'First .. Last), Consumed);
            when Conns.End_Of_Stream | Conns.Read_Failed =>
               R.Notify_Closed (Parser);
               exit;
            when Conns.Read_Timed_Out | Conns.Read_Cancelled =>
               exit;
         end case;
      end loop;
      Status := R.Status (Parser);
   end Drive_Reply;

   ---------------------------------------------------------------------------
   --  SRV-GREETING-001 (key integration): greeting + multiline EHLO parsed
   --  straight out of the scripted connection by the Phase-4 reply parser.
   ---------------------------------------------------------------------------

   procedure Test_Greeting_Ehlo (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ESMTP"))
        & SS.On_Command
            (SS.Prefix ("EHLO"),
             SS.Cont (250, "mail.example.com Hello")
             & SS.Cont (250, "SIZE 10240000")
             & SS.Line (250, "HELP"));
      P  : R.Reply_Parser := R.New_Parser (Def);
      PS : R.Parse_Status;
   begin
      SS.Open (C, Script);

      Drive_Reply (C, P, PS);
      Assert (PS = R.Complete, "greeting complete");
      Assert (R.Code (R.Current_Reply (P)) = 220, "greeting code 220");

      R.Reset (P);
      Send (C, "EHLO client.example" & SS.CRLF);
      Drive_Reply (C, P, PS);
      Assert (PS = R.Complete, "ehlo reply complete");
      declare
         Rep : constant R.Reply := R.Current_Reply (P);
      begin
         Assert (R.Code (Rep) = 250, "ehlo code 250");
         Assert (R.Line_Count (Rep) = 3, "three ehlo lines");
         Assert (R.Line (Rep, 1) = "mail.example.com Hello", "ehlo line 1");
         Assert (R.Line (Rep, 2) = "SIZE 10240000", "ehlo line 2");
         Assert (R.Line (Rep, 3) = "HELP", "ehlo line 3");
      end;
   end Test_Greeting_Ehlo;

   ---------------------------------------------------------------------------
   --  SRV-PREMATURE-001: the peer closes mid-reply; the parser reports an
   --  incomplete (not malformed) failure.
   ---------------------------------------------------------------------------

   procedure Test_Premature_Close (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Cont (250, "the peer vanishes after this line"))
        & SS.Hang_Up;
      P  : R.Reply_Parser := R.New_Parser (Def);
      PS : R.Parse_Status;
   begin
      SS.Open (C, Script);
      Drive_Reply (C, P, PS);
      Assert (PS = R.Failed, "mid-reply closure fails the parse");
      Assert (R.Is_Incomplete (P), "failure is incomplete, not malformed");
   end Test_Premature_Close;

   ---------------------------------------------------------------------------
   --  SRV-STARTTLS-001: a STARTTLS step flips the in-memory tls-active flag.
   ---------------------------------------------------------------------------

   procedure Test_Starttls (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ESMTP"))
        & SS.On_Starttls (SS.Prefix ("STARTTLS"), SS.Line (220, "Go ahead"));
      P  : R.Reply_Parser := R.New_Parser (Def);
      PS : R.Parse_Status;
   begin
      SS.Open (C, Script);
      Drive_Reply (C, P, PS);        --  greeting
      Assert (not SS.Is_Tls_Active (C), "tls inactive before STARTTLS");
      R.Reset (P);
      Send (C, "STARTTLS" & SS.CRLF);
      Drive_Reply (C, P, PS);
      Assert (PS = R.Complete and then R.Code (R.Current_Reply (P)) = 220,
              "STARTTLS acknowledged");
      Assert (SS.Is_Tls_Active (C), "tls active after STARTTLS");
   end Test_Starttls;

   ---------------------------------------------------------------------------
   --  SRV-DATA-001: the message body sent after DATA/354 is captured, dot
   --  unstuffed.
   ---------------------------------------------------------------------------

   procedure Test_Data_Capture (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ESMTP"))
        & SS.On_Command (SS.Prefix ("MAIL FROM"), SS.Line (250, "OK"))
        & SS.On_Command (SS.Prefix ("RCPT TO"), SS.Line (250, "OK"))
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "Go"),
                      SS.Line (250, "Queued"));
      P  : R.Reply_Parser := R.New_Parser (Def);
      PS : R.Parse_Status;
   begin
      SS.Open (C, Script);
      Drive_Reply (C, P, PS);                             --  greeting

      R.Reset (P);
      Send (C, "MAIL FROM:<a@x>" & SS.CRLF);
      Drive_Reply (C, P, PS);

      R.Reset (P);
      Send (C, "RCPT TO:<b@y>" & SS.CRLF);
      Drive_Reply (C, P, PS);

      R.Reset (P);
      Send (C, "DATA" & SS.CRLF);
      Drive_Reply (C, P, PS);
      Assert (R.Code (R.Current_Reply (P)) = 354, "354 for DATA");

      --  Body: a header, a blank line, a body line, a dot-stuffed line, end.
      R.Reset (P);
      Send (C, "Subject: t" & SS.CRLF & SS.CRLF & "Hello" & SS.CRLF
            & "..dotted" & SS.CRLF & "." & SS.CRLF);
      Drive_Reply (C, P, PS);
      Assert (R.Code (R.Current_Reply (P)) = 250, "250 after body");
      Assert (SS.Data_Body (C) = "Subject: t" & SS.CRLF & SS.CRLF & "Hello"
              & SS.CRLF & ".dotted" & SS.CRLF,
              "captured body is dot-unstuffed");
      Assert (SS.Transaction_Count (C) = 1, "one transaction");
   end Test_Data_Capture;

   ---------------------------------------------------------------------------
   --  SRV-AUTH-001: the server's 334 challenges capture the client's base64
   --  responses (AUTH LOGIN, two rounds).
   ---------------------------------------------------------------------------

   procedure Test_Auth_Capture (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ESMTP"))
        & SS.On_Command (SS.Exact ("AUTH LOGIN"), SS.Line (334, "VXNlcm5hbWU6"))
        & SS.Expect_Response (SS.Line (334, "UGFzc3dvcmQ6"))
        & SS.Expect_Response (SS.Line (235, "Authenticated"));
      P  : R.Reply_Parser := R.New_Parser (Def);
      PS : R.Parse_Status;
   begin
      SS.Open (C, Script);
      Drive_Reply (C, P, PS);                             --  greeting

      R.Reset (P);
      Send (C, "AUTH LOGIN" & SS.CRLF);
      Drive_Reply (C, P, PS);
      Assert (R.Code (R.Current_Reply (P)) = 334, "username challenge");

      R.Reset (P);
      Send (C, "dXNlcg==" & SS.CRLF);                     --  base64 "user"
      Drive_Reply (C, P, PS);
      Assert (R.Code (R.Current_Reply (P)) = 334, "password challenge");

      R.Reset (P);
      Send (C, "cGFzcw==" & SS.CRLF);                     --  base64 "pass"
      Drive_Reply (C, P, PS);
      Assert (R.Code (R.Current_Reply (P)) = 235, "authenticated");

      Assert (SS.Auth_Response_Count (C) = 2, "two responses captured");
      Assert (SS.Auth_Response (C, 1) = "dXNlcg==", "username response");
      Assert (SS.Auth_Response (C, 2) = "cGFzcw==", "password response");
   end Test_Auth_Capture;

   ---------------------------------------------------------------------------
   --  SRV-RCPT-001: partial recipient acceptance -- one accepted, one rejected.
   ---------------------------------------------------------------------------

   procedure Test_Partial_Recipients (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ESMTP"))
        & SS.On_Command (SS.Prefix ("RCPT TO:<good"), SS.Line (250, "OK"))
        & SS.On_Command (SS.Prefix ("RCPT TO:<bad"),
                         SS.Line (550, "No such user"));
      P  : R.Reply_Parser := R.New_Parser (Def);
      PS : R.Parse_Status;
   begin
      SS.Open (C, Script);
      Drive_Reply (C, P, PS);                             --  greeting

      R.Reset (P);
      Send (C, "RCPT TO:<good@x>" & SS.CRLF);
      Drive_Reply (C, P, PS);
      Assert (R.Code (R.Current_Reply (P)) = 250, "first recipient accepted");

      R.Reset (P);
      Send (C, "RCPT TO:<bad@x>" & SS.CRLF);
      Drive_Reply (C, P, PS);
      Assert (R.Code (R.Current_Reply (P)) = 550, "second recipient rejected");
   end Test_Partial_Recipients;

   ---------------------------------------------------------------------------
   --  SRV-BDAT-001: a BDAT chunk payload is captured verbatim.
   ---------------------------------------------------------------------------

   procedure Test_Bdat_Capture (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Payload : constant String := "hello bdat world";
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ESMTP"))
        & SS.On_Bdat (SS.Prefix ("BDAT"), SS.Line (250, "Chunk stored"));
      P  : R.Reply_Parser := R.New_Parser (Def);
      PS : R.Parse_Status;
   begin
      SS.Open (C, Script);
      Drive_Reply (C, P, PS);                             --  greeting

      R.Reset (P);
      Send (C, "BDAT" & Integer'Image (Payload'Length) & " LAST" & SS.CRLF);
      Send (C, Payload);
      Drive_Reply (C, P, PS);
      Assert (R.Code (R.Current_Reply (P)) = 250, "chunk acknowledged");
      Assert (SS.Bdat_Payload (C) = Payload, "payload captured verbatim");
   end Test_Bdat_Capture;

   ---------------------------------------------------------------------------
   --  SRV-FLOOD-001: a reply with many lines parses within the line ceiling.
   ---------------------------------------------------------------------------

   procedure Test_Reply_Flood (T : in out Fixture) is
      pragma Unreferenced (T);
      C     : aliased SS.Scripted_Connection;

      function Big_Ehlo return String is
         Acc : String (1 .. 400);
         Len : Natural := 0;
         procedure Put (S : String) is
         begin
            Acc (Len + 1 .. Len + S'Length) := S;
            Len := Len + S'Length;
         end Put;
      begin
         for I in 1 .. 9 loop
            Put (SS.Cont (250, "CAP" & Integer'Image (I)));
         end loop;
         Put (SS.Line (250, "DONE"));
         return Acc (1 .. Len);
      end Big_Ehlo;

      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ESMTP"))
        & SS.On_Command (SS.Prefix ("EHLO"), Big_Ehlo);
      P  : R.Reply_Parser := R.New_Parser (Def);
      PS : R.Parse_Status;
   begin
      SS.Open (C, Script);
      Drive_Reply (C, P, PS);                             --  greeting
      R.Reset (P);
      Send (C, "EHLO x" & SS.CRLF);
      Drive_Reply (C, P, PS);
      Assert (PS = R.Complete, "flood reply complete");
      Assert (R.Line_Count (R.Current_Reply (P)) = 10, "ten lines parsed");
   end Test_Reply_Flood;

   ---------------------------------------------------------------------------
   --  SRV-421-001: the server sends 421 and drops the connection.
   ---------------------------------------------------------------------------

   procedure Test_Server_421 (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ESMTP"))
        & SS.On_Command (SS.Prefix ("MAIL"),
                         SS.Line (421, "Service shutting down"),
                         Then_Close => True);
      P    : R.Reply_Parser := R.New_Parser (Def);
      PS   : R.Parse_Status;
      Buf  : Octet_Array (1 .. 16);
      Last : Natural;
      RS   : Conns.Read_Status;
   begin
      SS.Open (C, Script);
      Drive_Reply (C, P, PS);                             --  greeting
      R.Reset (P);
      Send (C, "MAIL FROM:<a@x>" & SS.CRLF);
      Drive_Reply (C, P, PS);
      Assert (R.Code (R.Current_Reply (P)) = 421, "421 shutdown");
      --  After the 421 drains, the connection is closed.
      C.Read (Buf, Last, RS);
      Assert (RS = Conns.End_Of_Stream, "connection dropped after 421");
   end Test_Server_421;

   ---------------------------------------------------------------------------
   --  SRV-SLOW-001: a slow peer -- fragments released only as the clock
   --  advances -- times out until time passes, then delivers.
   ---------------------------------------------------------------------------

   procedure Test_Slow_Peer (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "slow greeting"), Fragments => 2,
                    Delay_By => 1.0);
      P  : R.Reply_Parser := R.New_Parser (Def);
      PS : R.Parse_Status;
      Buf  : Octet_Array (1 .. 64);
      Last : Natural;
      RS   : Conns.Read_Status;
   begin
      SS.Open (C, Script);

      --  Nothing released yet: the first fragment is due at t = 1.
      C.Read (Buf, Last, RS);
      Assert (RS = Conns.Read_Timed_Out, "no bytes before the release instant");

      SS.Advance (C, 1.0);   --  releases fragment 1
      C.Read (Buf, Last, RS);
      Assert (RS = Conns.Received, "fragment 1 after first advance");
      R.Feed (P, Buf (Buf'First .. Last), Last);
      Assert (R.Status (P) = R.Incomplete, "still incomplete after fragment 1");

      SS.Advance (C, 1.0);   --  releases fragment 2 (due at t = 2)
      Drive_Reply (C, P, PS);
      Assert (PS = R.Complete, "complete once the peer catches up");
   end Test_Slow_Peer;

   ---------------------------------------------------------------------------
   --  SRV-REUSE-001: two DATA transactions on one connection.
   ---------------------------------------------------------------------------

   procedure Test_Connection_Reuse (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ESMTP"))
        & SS.On_Command (SS.Prefix ("MAIL"), SS.Line (250, "OK"))
        & SS.On_Command (SS.Prefix ("RCPT"), SS.Line (250, "OK"))
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "Go"), SS.Line (250, "Q1"))
        & SS.On_Command (SS.Prefix ("MAIL"), SS.Line (250, "OK"))
        & SS.On_Command (SS.Prefix ("RCPT"), SS.Line (250, "OK"))
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "Go"), SS.Line (250, "Q2"));
      P  : R.Reply_Parser := R.New_Parser (Def);
      PS : R.Parse_Status;

      procedure One_Transaction (Body_Text : String) is
      begin
         R.Reset (P);
         Send (C, "MAIL FROM:<a@x>" & SS.CRLF);
         Drive_Reply (C, P, PS);
         R.Reset (P);
         Send (C, "RCPT TO:<b@y>" & SS.CRLF);
         Drive_Reply (C, P, PS);
         R.Reset (P);
         Send (C, "DATA" & SS.CRLF);
         Drive_Reply (C, P, PS);
         R.Reset (P);
         Send (C, Body_Text & SS.CRLF & "." & SS.CRLF);
         Drive_Reply (C, P, PS);
         Assert (R.Code (R.Current_Reply (P)) = 250, "transaction accepted");
      end One_Transaction;
   begin
      SS.Open (C, Script);
      Drive_Reply (C, P, PS);                             --  greeting
      One_Transaction ("first message");
      One_Transaction ("second message");
      Assert (SS.Transaction_Count (C) = 2, "two transactions on one connection");
      Assert (SS.Data_Body (C) = "second message" & SS.CRLF,
              "last body captured");
   end Test_Connection_Reuse;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("SRV-GREETING-001: greeting+EHLO parsed from connection",
         Test_Greeting_Ehlo'Access));
      Suite.Add_Test
        (Caller.Create ("SRV-PREMATURE-001: mid-reply closure is incomplete",
         Test_Premature_Close'Access));
      Suite.Add_Test
        (Caller.Create ("SRV-STARTTLS-001: STARTTLS flips tls-active",
         Test_Starttls'Access));
      Suite.Add_Test
        (Caller.Create ("SRV-DATA-001: DATA body captured dot-unstuffed",
         Test_Data_Capture'Access));
      Suite.Add_Test
        (Caller.Create ("SRV-AUTH-001: auth responses captured",
         Test_Auth_Capture'Access));
      Suite.Add_Test
        (Caller.Create ("SRV-RCPT-001: partial recipient acceptance",
         Test_Partial_Recipients'Access));
      Suite.Add_Test
        (Caller.Create ("SRV-BDAT-001: BDAT payload captured",
         Test_Bdat_Capture'Access));
      Suite.Add_Test
        (Caller.Create ("SRV-FLOOD-001: many-line reply flood",
         Test_Reply_Flood'Access));
      Suite.Add_Test
        (Caller.Create ("SRV-421-001: server 421 then close",
         Test_Server_421'Access));
      Suite.Add_Test
        (Caller.Create ("SRV-SLOW-001: slow peer released by the clock",
         Test_Slow_Peer'Access));
      Suite.Add_Test
        (Caller.Create ("SRV-REUSE-001: connection reuse across transactions",
         Test_Connection_Reuse'Access));
   end Add_Tests;

end Server_Tests;
