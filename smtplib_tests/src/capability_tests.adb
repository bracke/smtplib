with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Errors;
with Smtplib.Limits;
with Smtplib.Results;
with Smtplib.Protocol_Replies;
with Smtplib.Capabilities;

package body Capability_Tests is

   use Smtplib;
   package R renames Smtplib.Protocol_Replies;
   package Cap renames Smtplib.Capabilities;
   use type R.Parse_Status;
   use type Cap.Capability_Keyword;
   use type Cap.Generation_Number;

   Def : constant Smtplib.Limits.Resource_Limits :=
     Smtplib.Limits.Conservative_Defaults;

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in S'Range loop
         Buf (S'First + Buf'First - 1 + (I - S'First)) :=
           Octet (Character'Pos (S (I)));
      end loop;
      return Buf;
   end Bytes;

   --  Turn a raw EHLO reply text into a parsed Reply.
   function Make_Reply (Msg : String) return R.Reply is
      P : R.Reply_Parser := R.New_Parser (Def);
      C : Natural;
   begin
      R.Feed (P, Bytes (Msg), C);
      pragma Assert (R.Status (P) = R.Complete);
      return R.Current_Reply (P);
   end Make_Reply;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   --  CAP-001 / CAP-006: known + unknown mix, order preserved.
   procedure Test_Known_Unknown_Mix (T : in out Fixture) is
      pragma Unreferenced (T);
      Msg : constant String :=
        "250-mail.example.com Hello" & CRLF &
        "250-SIZE 10240000" & CRLF &
        "250-PIPELINING" & CRLF &
        "250-AUTH PLAIN LOGIN" & CRLF &
        "250-XCUSTOM foo bar" & CRLF &
        "250 HELP" & CRLF;
      O : constant Cap.Parse_Outcome := Cap.Parse (Make_Reply (Msg), Def);
   begin
      Assert (Cap.Is_Success (O), "parse succeeds");
      declare
         S : constant Cap.Capability_Set := Cap.Snapshot (O);
      begin
         Assert (Cap.Supports (S, Cap.Cap_Size), "SIZE");
         Assert (Cap.Supports (S, Cap.Cap_Pipelining), "PIPELINING");
         Assert (Cap.Supports (S, Cap.Cap_Auth), "AUTH");
         Assert (Cap.Supports (S, Cap.Cap_Help), "HELP");
         Assert (not Cap.Supports (S, Cap.Cap_Starttls), "no STARTTLS");

         --  Five capability entries in exact server order.
         Assert (Cap.Entry_Count (S) = 5, "five entries");
         Assert (Cap.Entry_Is_Known (S, 1)
                 and then Cap.Entry_Keyword (S, 1) = Cap.Cap_Size, "e1 SIZE");
         Assert (Cap.Entry_Keyword (S, 2) = Cap.Cap_Pipelining, "e2 PIPELINING");
         Assert (Cap.Entry_Keyword (S, 3) = Cap.Cap_Auth, "e3 AUTH");
         Assert (not Cap.Entry_Is_Known (S, 4), "e4 unknown");
         Assert (Cap.Entry_Text (S, 4) = "XCUSTOM foo bar", "e4 verbatim");
         Assert (Cap.Entry_Keyword (S, 5) = Cap.Cap_Help, "e5 HELP");
      end;
   end Test_Known_Unknown_Mix;

   --  CAP-002: ASCII case-insensitive keyword matching.
   procedure Test_Case_Insensitive (T : in out Fixture) is
      pragma Unreferenced (T);
      Msg : constant String :=
        "250-mail Hello" & CRLF & "250 SiZe 5000" & CRLF;
      O : constant Cap.Parse_Outcome := Cap.Parse (Make_Reply (Msg), Def);
      S : constant Cap.Capability_Set := Cap.Snapshot (O);
   begin
      Assert (Cap.Supports (S, Cap.Cap_Size), "lowercase size recognized");
      Assert (Cap.Has_Size_Limit (S) and then Cap.Size_Limit (S) = 5000,
              "size value parsed");
   end Test_Case_Insensitive;

   --  CAP-003: SIZE parameter variants.
   procedure Test_Size_Parameter (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      declare
         S : constant Cap.Capability_Set :=
           Cap.Snapshot
             (Cap.Parse
                (Make_Reply ("250-h" & CRLF & "250 SIZE 10240000" & CRLF), Def));
      begin
         Assert (Cap.Has_Size_Limit (S) and then Cap.Size_Limit (S) = 10240000,
                 "explicit size");
      end;
      declare
         S : constant Cap.Capability_Set :=
           Cap.Snapshot
             (Cap.Parse (Make_Reply ("250-h" & CRLF & "250 SIZE" & CRLF), Def));
      begin
         Assert (Cap.Supports (S, Cap.Cap_Size), "bare SIZE supported");
         Assert (not Cap.Has_Size_Limit (S), "bare SIZE has no limit");
      end;
      declare
         S : constant Cap.Capability_Set :=
           Cap.Snapshot
             (Cap.Parse (Make_Reply ("250-h" & CRLF & "250 SIZE 0" & CRLF), Def));
      begin
         Assert (not Cap.Has_Size_Limit (S), "SIZE 0 has no limit");
      end;
   end Test_Size_Parameter;

   --  CAP-004: AUTH mechanism list, order, case-insensitive membership.
   procedure Test_Auth_Mechanisms (T : in out Fixture) is
      pragma Unreferenced (T);
      Msg : constant String :=
        "250-h" & CRLF & "250 AUTH PLAIN LOGIN SCRAM-SHA-256" & CRLF;
      S : constant Cap.Capability_Set :=
        Cap.Snapshot (Cap.Parse (Make_Reply (Msg), Def));
   begin
      Assert (Cap.Auth_Mechanism_Count (S) = 3, "three mechanisms");
      Assert (Cap.Auth_Mechanism (S, 1) = "PLAIN", "m1");
      Assert (Cap.Auth_Mechanism (S, 2) = "LOGIN", "m2");
      Assert (Cap.Auth_Mechanism (S, 3) = "SCRAM-SHA-256", "m3");
      Assert (Cap.Has_Auth_Mechanism (S, "plain"), "case-insensitive member");
      Assert (not Cap.Has_Auth_Mechanism (S, "DIGEST-MD5"), "absent member");
   end Test_Auth_Mechanisms;

   --  CAP-DUP-001: a duplicate boolean keyword stays present, keeps the first
   --  entry, and records a warning.
   procedure Test_Duplicate_Boolean (T : in out Fixture) is
      pragma Unreferenced (T);
      Msg : constant String :=
        "250-h" & CRLF & "250-PIPELINING" & CRLF & "250 PIPELINING" & CRLF;
      O : constant Cap.Parse_Outcome := Cap.Parse (Make_Reply (Msg), Def);
      S : constant Cap.Capability_Set := Cap.Snapshot (O);
   begin
      Assert (Cap.Supports (S, Cap.Cap_Pipelining), "still supported");
      Assert (Cap.Entry_Count (S) = 1, "duplicate entry dropped (keep first)");
      Assert (Smtplib.Results.Length (Cap.Warnings (O)) >= 1, "warning recorded");
   end Test_Duplicate_Boolean;

   --  CAP-DUP-002: repeated AUTH lines union their mechanisms in first-seen
   --  order.
   procedure Test_Duplicate_Auth (T : in out Fixture) is
      pragma Unreferenced (T);
      Msg : constant String :=
        "250-h" & CRLF &
        "250-AUTH PLAIN LOGIN" & CRLF &
        "250 AUTH LOGIN CRAM-MD5" & CRLF;
      S : constant Cap.Capability_Set :=
        Cap.Snapshot (Cap.Parse (Make_Reply (Msg), Def));
   begin
      Assert (Cap.Auth_Mechanism_Count (S) = 3, "unioned to three");
      Assert (Cap.Auth_Mechanism (S, 1) = "PLAIN", "m1 PLAIN");
      Assert (Cap.Auth_Mechanism (S, 2) = "LOGIN", "m2 LOGIN");
      Assert (Cap.Auth_Mechanism (S, 3) = "CRAM-MD5", "m3 CRAM-MD5");
   end Test_Duplicate_Auth;

   --  CAP-DUP-003: a conflicting second SIZE fails in Strict mode.
   procedure Test_Size_Conflict_Strict (T : in out Fixture) is
      pragma Unreferenced (T);
      Msg : constant String :=
        "250-h" & CRLF & "250-SIZE 1000" & CRLF & "250 SIZE 2000" & CRLF;
      O : constant Cap.Parse_Outcome :=
        Cap.Parse (Make_Reply (Msg), Def, Mode => R.Strict);
   begin
      Assert (Cap.Is_Failure (O), "strict SIZE conflict fails");
      Assert (Smtplib.Errors.Message_Key (Cap.Error (O)) =
              "smtplib.smtp.capability-size-conflict", "conflict key");
   end Test_Size_Conflict_Strict;

   --  CAP-DUP-004: a conflicting SIZE resolves to the smallest with a warning
   --  in Compatible mode.
   procedure Test_Size_Conflict_Compatible (T : in out Fixture) is
      pragma Unreferenced (T);
      Msg : constant String :=
        "250-h" & CRLF & "250-SIZE 2000" & CRLF & "250 SIZE 1000" & CRLF;
      O : constant Cap.Parse_Outcome :=
        Cap.Parse (Make_Reply (Msg), Def, Mode => R.Compatible);
   begin
      Assert (Cap.Is_Success (O), "compatible tolerates conflict");
      Assert (Cap.Size_Limit (Cap.Snapshot (O)) = 1000, "smallest size wins");
      Assert (Smtplib.Results.Length (Cap.Warnings (O)) >= 1, "warning recorded");
   end Test_Size_Conflict_Compatible;

   --  CAP-005: the post-STARTTLS transition bumps the generation, marks the
   --  snapshot post-TLS, and discards the pre-TLS capabilities.
   procedure Test_Generation_Bump (T : in out Fixture) is
      pragma Unreferenced (T);
      Pre_Msg : constant String :=
        "250-h" & CRLF & "250-SIZE 1000" & CRLF &
        "250-STARTTLS" & CRLF & "250 PIPELINING" & CRLF;
      Post_Msg : constant String :=
        "250-h" & CRLF & "250-AUTH PLAIN" & CRLF & "250 SIZE 5000" & CRLF;
      Pre : constant Cap.Capability_Set :=
        Cap.Snapshot (Cap.Parse (Make_Reply (Pre_Msg), Def, Generation => 1));
      Post_O : constant Cap.Parse_Outcome :=
        Cap.After_Starttls (Pre, Make_Reply (Post_Msg), Def);
      Post : constant Cap.Capability_Set := Cap.Snapshot (Post_O);
   begin
      Assert (Cap.Generation (Pre) = 1, "pre generation 1");
      Assert (Cap.Supports (Pre, Cap.Cap_Starttls), "pre advertises STARTTLS");
      Assert (Cap.Next_Generation (Pre) = 2, "next generation 2");
      Assert (Cap.Generation (Post) = 2, "post generation 2");
      Assert (Cap.Is_Post_Tls (Post), "post-TLS flagged");
      Assert (Cap.Supports (Post, Cap.Cap_Auth), "post advertises AUTH");
      --  Pre-TLS capabilities are gone from the fresh snapshot.
      Assert (not Cap.Supports (Post, Cap.Cap_Starttls), "STARTTLS discarded");
      Assert (not Cap.Supports (Post, Cap.Cap_Pipelining), "PIPELINING discarded");
      Assert (Cap.Has_Size_Limit (Post) and then Cap.Size_Limit (Post) = 5000,
              "post SIZE replaces pre SIZE");
   end Test_Generation_Bump;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("CAP-001: known + unknown mix, order preserved",
         Test_Known_Unknown_Mix'Access));
      Suite.Add_Test
        (Caller.Create ("CAP-002: case-insensitive matching",
         Test_Case_Insensitive'Access));
      Suite.Add_Test
        (Caller.Create ("CAP-003: SIZE parameter", Test_Size_Parameter'Access));
      Suite.Add_Test
        (Caller.Create ("CAP-004: AUTH mechanisms",
         Test_Auth_Mechanisms'Access));
      Suite.Add_Test
        (Caller.Create ("CAP-DUP-001: duplicate boolean keyword",
         Test_Duplicate_Boolean'Access));
      Suite.Add_Test
        (Caller.Create ("CAP-DUP-002: duplicate AUTH union",
         Test_Duplicate_Auth'Access));
      Suite.Add_Test
        (Caller.Create ("CAP-DUP-003: SIZE conflict strict fail",
         Test_Size_Conflict_Strict'Access));
      Suite.Add_Test
        (Caller.Create ("CAP-DUP-004: SIZE conflict compatible smallest",
         Test_Size_Conflict_Compatible'Access));
      Suite.Add_Test
        (Caller.Create ("CAP-005: generation bump / post-TLS discard",
         Test_Generation_Bump'Access));
   end Add_Tests;

end Capability_Tests;
