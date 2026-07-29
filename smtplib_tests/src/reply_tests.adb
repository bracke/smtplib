with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Errors;
with Smtplib.Limits;
with Smtplib.Results;
with Smtplib.Protocol_Replies;

package body Reply_Tests is

   use Smtplib;
   package R renames Smtplib.Protocol_Replies;
   use type R.Parse_Status;
   use type R.Reply_Class;

   --  A Latin-1 string literal as an octet array (CR/LF encoded as \r \n).
   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in S'Range loop
         Buf (S'First + Buf'First - 1 + (I - S'First)) :=
           Octet (Character'Pos (S (I)));
      end loop;
      return Buf;
   end Bytes;

   Def : constant Smtplib.Limits.Resource_Limits :=
     Smtplib.Limits.Conservative_Defaults;

   --  Feed a whole buffer at a fixed chunk size, stopping when the parser
   --  leaves the Incomplete state; reports the total octets consumed.
   procedure Feed_Chunks
     (P    : in out R.Reply_Parser;
      Buf  : Octet_Array;
      Chunk : Positive;
      Total : out Natural)
   is
      I : Integer := Buf'First;
   begin
      Total := 0;
      while I <= Buf'Last and then R.Status (P) = R.Incomplete loop
         declare
            Hi : constant Integer := Integer'Min (I + Chunk - 1, Buf'Last);
            C  : Natural;
         begin
            R.Feed (P, Buf (I .. Hi), C);
            Total := Total + C;
            I := I + C;
         end;
      end loop;
   end Feed_Chunks;

   --  SMTP-REPLY-001: a single-line reply.
   procedure Test_Single (T : in out Fixture) is
      pragma Unreferenced (T);
      P : R.Reply_Parser := R.New_Parser (Def);
      C : Natural;
   begin
      R.Feed (P, Bytes ("250 OK" & ASCII.CR & ASCII.LF), C);
      Assert (R.Status (P) = R.Complete, "single-line complete");
      Assert (C = 8, "consumed whole line");
      declare
         Rep : constant R.Reply := R.Current_Reply (P);
      begin
         Assert (R.Code (Rep) = 250, "code 250");
         Assert (R.Class (Rep) = R.Positive_Completion, "2xx positive");
         Assert (R.Line_Count (Rep) = 1, "one line");
         Assert (R.Line (Rep, 1) = "OK", "line text");
         Assert (R.Is_Positive (Rep), "is positive");
      end;
   end Test_Single;

   --  SMTP-REPLY-002: a multiline reply (final code wins, all lines kept).
   procedure Test_Multiline (T : in out Fixture) is
      pragma Unreferenced (T);
      P : R.Reply_Parser := R.New_Parser (Def);
      C : Natural;
      Msg : constant String :=
        "250-mail.example.com Hello" & ASCII.CR & ASCII.LF &
        "250-SIZE 10240000" & ASCII.CR & ASCII.LF &
        "250 HELP" & ASCII.CR & ASCII.LF;
   begin
      R.Feed (P, Bytes (Msg), C);
      Assert (R.Status (P) = R.Complete, "multiline complete");
      Assert (C = Msg'Length, "consumed whole reply");
      declare
         Rep : constant R.Reply := R.Current_Reply (P);
      begin
         Assert (R.Code (Rep) = 250, "code 250");
         Assert (R.Line_Count (Rep) = 3, "three lines");
         Assert (R.Line (Rep, 1) = "mail.example.com Hello", "line 1");
         Assert (R.Line (Rep, 2) = "SIZE 10240000", "line 2");
         Assert (R.Line (Rep, 3) = "HELP", "line 3");
      end;
   end Test_Multiline;

   --  SMTP-REPLY-003: EVERY fragmentation boundary yields an identical parse
   --  and identical exact bytes-consumed. Feeds byte-by-byte, all-at-once, and
   --  a two-chunk split at every offset.
   procedure Test_Fragmentation (T : in out Fixture) is
      pragma Unreferenced (T);
      Msg : constant String :=
        "250-mail.example.com Hello" & ASCII.CR & ASCII.LF &
        "250-SIZE 10240000" & ASCII.CR & ASCII.LF &
        "250 HELP" & ASCII.CR & ASCII.LF;
      Buf : constant Octet_Array := Bytes (Msg);
      N   : constant Natural := Buf'Length;

      procedure Check (Rep : R.Reply; Label : String) is
      begin
         Assert (R.Code (Rep) = 250, Label & ": code");
         Assert (R.Line_Count (Rep) = 3, Label & ": lines");
         Assert (R.Line (Rep, 1) = "mail.example.com Hello", Label & ": l1");
         Assert (R.Line (Rep, 2) = "SIZE 10240000", Label & ": l2");
         Assert (R.Line (Rep, 3) = "HELP", Label & ": l3");
      end Check;
   begin
      --  Fixed chunk sizes 1 .. N (1 = byte-by-byte, N = all-at-once).
      for Chunk in 1 .. N loop
         declare
            P     : R.Reply_Parser := R.New_Parser (Def);
            Total : Natural;
         begin
            Feed_Chunks (P, Buf, Chunk, Total);
            Assert (R.Status (P) = R.Complete,
                    "chunk" & Integer'Image (Chunk) & " complete");
            Assert (Total = N,
                    "chunk" & Integer'Image (Chunk) & " consumed all");
            Check (R.Current_Reply (P), "chunk" & Integer'Image (Chunk));
         end;
      end loop;

      --  Two-chunk split at every offset.
      for Split in 1 .. N - 1 loop
         declare
            P      : R.Reply_Parser := R.New_Parser (Def);
            C1, C2 : Natural := 0;
         begin
            R.Feed (P, Buf (1 .. Split), C1);
            Assert (R.Status (P) = R.Incomplete,
                    "split" & Integer'Image (Split) & " partial");
            R.Feed (P, Buf (Split + 1 .. N), C2);
            Assert (R.Status (P) = R.Complete,
                    "split" & Integer'Image (Split) & " complete");
            Assert (C1 + C2 = N,
                    "split" & Integer'Image (Split) & " consumed all");
            Check (R.Current_Reply (P), "split" & Integer'Image (Split));
         end;
      end loop;
   end Test_Fragmentation;

   --  SMTP-REPLY-004: inconsistent line codes are rejected in Strict mode.
   procedure Test_Inconsistent_Strict (T : in out Fixture) is
      pragma Unreferenced (T);
      P : R.Reply_Parser := R.New_Parser (Def, Mode => R.Strict);
      C : Natural;
   begin
      R.Feed (P, Bytes ("250-first" & ASCII.CR & ASCII.LF &
                        "251 second" & ASCII.CR & ASCII.LF), C);
      Assert (R.Status (P) = R.Failed, "strict mismatch fails");
      Assert (Smtplib.Errors.Message_Key (R.Failure (P)) =
              "smtplib.smtp.reply-inconsistent-code", "inconsistent key");
      Assert (not R.Is_Incomplete (P), "not an incomplete failure");
   end Test_Inconsistent_Strict;

   --  SMTP-REPLY-005: inconsistent codes tolerated in Compatible mode; the
   --  final code wins and a warning is recorded.
   procedure Test_Inconsistent_Compatible (T : in out Fixture) is
      pragma Unreferenced (T);
      P : R.Reply_Parser := R.New_Parser (Def, Mode => R.Compatible);
      C : Natural;
   begin
      R.Feed (P, Bytes ("250-first" & ASCII.CR & ASCII.LF &
                        "251 second" & ASCII.CR & ASCII.LF), C);
      Assert (R.Status (P) = R.Complete, "compatible tolerates mismatch");
      Assert (R.Code (R.Current_Reply (P)) = 251, "final code wins");
      Assert (Smtplib.Results.Length (R.Warnings (P)) >= 1, "warning recorded");
   end Test_Inconsistent_Compatible;

   --  SMTP-REPLY-006/013: closure mid-reply is an incomplete failure, distinct
   --  from a malformed one.
   procedure Test_Incomplete_Close (T : in out Fixture) is
      pragma Unreferenced (T);
      P : R.Reply_Parser := R.New_Parser (Def);
      C : Natural;
   begin
      R.Feed (P, Bytes ("250-mail" & ASCII.CR & ASCII.LF & "250 OK"), C);
      Assert (R.Status (P) = R.Incomplete, "still incomplete");
      R.Notify_Closed (P);
      Assert (R.Status (P) = R.Failed, "closed mid-reply fails");
      Assert (R.Is_Incomplete (P), "flagged incomplete");
      Assert (Smtplib.Errors.Message_Key (R.Failure (P)) =
              "smtplib.smtp.reply-incomplete", "incomplete key");
   end Test_Incomplete_Close;

   --  SMTP-REPLY-007: a bare CR is rejected.
   procedure Test_Bare_CR (T : in out Fixture) is
      pragma Unreferenced (T);
      P : R.Reply_Parser := R.New_Parser (Def);
      C : Natural;
   begin
      R.Feed (P, Bytes ("250" & ASCII.CR & "OK" & ASCII.CR & ASCII.LF), C);
      Assert (R.Status (P) = R.Failed, "bare CR fails");
      Assert (Smtplib.Errors.Message_Key (R.Failure (P)) =
              "smtplib.smtp.reply-bare-cr", "bare-cr key");
   end Test_Bare_CR;

   --  SMTP-REPLY-008: a bare LF is rejected.
   procedure Test_Bare_LF (T : in out Fixture) is
      pragma Unreferenced (T);
      P : R.Reply_Parser := R.New_Parser (Def);
      C : Natural;
   begin
      R.Feed (P, Bytes ("250 OK" & ASCII.LF), C);
      Assert (R.Status (P) = R.Failed, "bare LF fails");
      Assert (Smtplib.Errors.Message_Key (R.Failure (P)) =
              "smtplib.smtp.reply-bare-lf", "bare-lf key");
   end Test_Bare_LF;

   --  SMTP-REPLY-009: an overlong line is rejected before unbounded growth.
   procedure Test_Overlong (T : in out Fixture) is
      pragma Unreferenced (T);
      L : Smtplib.Limits.Resource_Limits := Def;
   begin
      L.Max_Reply_Line_Length := 20;
      declare
         P : R.Reply_Parser := R.New_Parser (L);
         C : Natural;
         Long_Line : constant String :=
           "250 " & [1 .. 40 => 'x'] & ASCII.CR & ASCII.LF;
      begin
         R.Feed (P, Bytes (Long_Line), C);
         Assert (R.Status (P) = R.Failed, "overlong fails");
         Assert (Smtplib.Errors.Message_Key (R.Failure (P)) =
                 "smtplib.smtp.reply-too-large", "too-large key");
      end;
   end Test_Overlong;

   --  SMTP-REPLY-010: too many lines is rejected.
   procedure Test_Too_Many_Lines (T : in out Fixture) is
      pragma Unreferenced (T);
      L : Smtplib.Limits.Resource_Limits := Def;
   begin
      L.Max_Reply_Line_Count := 2;
      declare
         P : R.Reply_Parser := R.New_Parser (L);
         C : Natural;
      begin
         R.Feed (P, Bytes ("250-a" & ASCII.CR & ASCII.LF &
                           "250-b" & ASCII.CR & ASCII.LF &
                           "250 c" & ASCII.CR & ASCII.LF), C);
         Assert (R.Status (P) = R.Failed, "too many lines fails");
         Assert (Smtplib.Errors.Message_Key (R.Failure (P)) =
                 "smtplib.smtp.reply-too-large", "too-large key");
      end;
   end Test_Too_Many_Lines;

   --  SMTP-REPLY-011: total-size overflow is rejected.
   procedure Test_Total_Overflow (T : in out Fixture) is
      pragma Unreferenced (T);
      L : Smtplib.Limits.Resource_Limits := Def;
   begin
      L.Max_Total_Reply_Size := 8;
      declare
         P : R.Reply_Parser := R.New_Parser (L);
         C : Natural;
      begin
         R.Feed (P, Bytes ("250 Hello" & ASCII.CR & ASCII.LF), C);
         Assert (R.Status (P) = R.Failed, "total overflow fails");
         Assert (Smtplib.Errors.Message_Key (R.Failure (P)) =
                 "smtplib.smtp.reply-too-large", "too-large key");
      end;
   end Test_Total_Overflow;

   --  SMTP-REPLY-012: non-numeric and out-of-range codes are rejected.
   procedure Test_Invalid_Code (T : in out Fixture) is
      pragma Unreferenced (T);
      C : Natural;
   begin
      declare
         P : R.Reply_Parser := R.New_Parser (Def);
      begin
         R.Feed (P, Bytes ("2x0 Hi" & ASCII.CR & ASCII.LF), C);
         Assert (R.Status (P) = R.Failed, "non-digit code fails");
         Assert (Smtplib.Errors.Message_Key (R.Failure (P)) =
                 "smtplib.smtp.reply-invalid-code", "invalid-code key");
      end;
      declare
         P : R.Reply_Parser := R.New_Parser (Def);
      begin
         R.Feed (P, Bytes ("600 Hi" & ASCII.CR & ASCII.LF), C);
         Assert (R.Status (P) = R.Failed, "6xx code fails");
      end;
   end Test_Invalid_Code;

   --  SMTP-REPLY-014: two replies in one read -- parse the first, the second
   --  stays unconsumed until Reset.
   procedure Test_Multiple_Replies (T : in out Fixture) is
      pragma Unreferenced (T);
      P   : R.Reply_Parser := R.New_Parser (Def);
      Buf : constant Octet_Array :=
        Bytes ("220 ready" & ASCII.CR & ASCII.LF &
               "250 done" & ASCII.CR & ASCII.LF);
      First_Len : constant Natural := 11;   --  "220 ready\r\n"
      C : Natural;
   begin
      R.Feed (P, Buf, C);
      Assert (R.Status (P) = R.Complete, "first reply ready");
      Assert (C = First_Len, "consumed only the first reply");
      Assert (R.Code (R.Current_Reply (P)) = 220, "first code 220");

      R.Reset (P);
      Assert (R.Status (P) = R.Incomplete, "reset back to incomplete");
      declare
         C2 : Natural;
      begin
         R.Feed (P, Buf (C + 1 .. Buf'Last), C2);
         Assert (R.Status (P) = R.Complete, "second reply ready");
         Assert (R.Code (R.Current_Reply (P)) = 250, "second code 250");
      end;
   end Test_Multiple_Replies;

   --  SMTP-ENH-001: an enhanced status code is parsed when class matches.
   procedure Test_Enhanced_Present (T : in out Fixture) is
      pragma Unreferenced (T);
      P : R.Reply_Parser := R.New_Parser (Def);
      C : Natural;
   begin
      R.Feed (P, Bytes ("550-5.7.1 Access denied" & ASCII.CR & ASCII.LF &
                        "550 5.7.1 Bye" & ASCII.CR & ASCII.LF), C);
      Assert (R.Status (P) = R.Complete, "complete");
      declare
         Rep : constant R.Reply := R.Current_Reply (P);
      begin
         Assert (R.Has_Enhanced_Status (Rep), "enhanced present");
         declare
            S : constant R.Enhanced_Status := R.Enhanced_Status_Of (Rep);
         begin
            Assert (R.Status_Class (S) = 5, "class 5");
            Assert (R.Status_Subject (S) = 7, "subject 7");
            Assert (R.Status_Detail (S) = 1, "detail 1");
            Assert (R.Image (S) = "5.7.1", "image");
         end;
      end;
   end Test_Enhanced_Present;

   --  SMTP-ENH-002: a leading d.d.d whose class disagrees with the reply code
   --  is ordinary text; absence never fails the parse.
   procedure Test_Enhanced_Absent (T : in out Fixture) is
      pragma Unreferenced (T);
      C : Natural;
   begin
      declare
         P : R.Reply_Parser := R.New_Parser (Def);
      begin
         --  Class 5 token on a 2xx reply -> not an enhanced status.
         R.Feed (P, Bytes ("250 5.7.1 looks-like-enh" & ASCII.CR & ASCII.LF), C);
         Assert (R.Status (P) = R.Complete, "complete");
         Assert (not R.Has_Enhanced_Status (R.Current_Reply (P)),
                 "class mismatch -> no enhanced status");
      end;
      declare
         P : R.Reply_Parser := R.New_Parser (Def);
      begin
         R.Feed (P, Bytes ("250 plain text" & ASCII.CR & ASCII.LF), C);
         Assert (R.Status (P) = R.Complete, "plain complete");
         Assert (not R.Has_Enhanced_Status (R.Current_Reply (P)),
                 "no enhanced status on plain text");
      end;
   end Test_Enhanced_Absent;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-001: single line", Test_Single'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-002: multiline", Test_Multiline'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-003: fragmentation boundaries",
         Test_Fragmentation'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-004: inconsistent codes strict reject",
         Test_Inconsistent_Strict'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-005: inconsistent codes compatible warn",
         Test_Inconsistent_Compatible'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-006: incomplete on mid-reply close",
         Test_Incomplete_Close'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-007: bare CR reject", Test_Bare_CR'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-008: bare LF reject", Test_Bare_LF'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-009: overlong line reject",
         Test_Overlong'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-010: too many lines reject",
         Test_Too_Many_Lines'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-011: total-size overflow reject",
         Test_Total_Overflow'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-012: invalid code reject",
         Test_Invalid_Code'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REPLY-014: multiple replies in one read",
         Test_Multiple_Replies'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-ENH-001: enhanced status present",
         Test_Enhanced_Present'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-ENH-002: enhanced status absent",
         Test_Enhanced_Absent'Access));
   end Add_Tests;

end Reply_Tests;
