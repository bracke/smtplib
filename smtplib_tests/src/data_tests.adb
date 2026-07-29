with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Limits;
with Smtplib.Protocol.Data;
with Smtplib.Protocol_Replies;

with Protocol_Support;
with Scripted_Servers;

package body Data_Tests is

   use Smtplib;
   package Data renames Smtplib.Protocol.Data;
   package PS renames Protocol_Support;
   package R renames Smtplib.Protocol_Replies;
   package SS renames Scripted_Servers;

   use type Data.Data_Progress;
   use type SS.Script;

   Def : constant Smtplib.Limits.Resource_Limits :=
     Smtplib.Limits.Conservative_Defaults;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   ---------------------------------------------------------------------------
   --  Wire helpers
   ---------------------------------------------------------------------------

   --  The whole transformed payload for Input, fed as one slice.
   function One_Slice
     (Input : Octet_Array;
      Mode  : Data.Line_Ending_Mode) return String
   is
      S  : PS.Capturing_Sink;
      Ok : Boolean;
   begin
      Data.Transform (Input, S, Mode, Ok);
      Assert (Ok, "one-slice transform succeeds");
      return PS.Captured (S);
   end One_Slice;

   function Wire
     (Text : String;
      Mode : Data.Line_Ending_Mode := Data.Canonicalize) return String is
     (One_Slice (PS.Bytes (Text), Mode));

   --  Feed Input split into two slices at offset K, then Finish.
   function Split_At
     (Input : Octet_Array;
      Mode  : Data.Line_Ending_Mode;
      K     : Natural) return String
   is
      S  : PS.Capturing_Sink;
      T  : Data.Transformer := Data.Init (Mode);
      Ok : Boolean;
   begin
      Data.Feed (T, Input (Input'First .. Input'First + K - 1), S, Ok);
      Assert (Ok, "split feed 1 ok");
      Data.Feed (T, Input (Input'First + K .. Input'Last), S, Ok);
      Assert (Ok, "split feed 2 ok");
      Data.Finish (T, S, Ok);
      Assert (Ok, "split finish ok");
      return PS.Captured (S);
   end Split_At;

   --  Feed Input one octet at a time, then Finish.
   function Byte_By_Byte
     (Input : Octet_Array;
      Mode  : Data.Line_Ending_Mode) return String
   is
      S  : PS.Capturing_Sink;
      T  : Data.Transformer := Data.Init (Mode);
      Ok : Boolean;
   begin
      for I in Input'Range loop
         Data.Feed (T, Input (I .. I), S, Ok);
         Assert (Ok, "single-byte feed ok");
      end loop;
      Data.Finish (T, S, Ok);
      Assert (Ok, "byte-by-byte finish ok");
      return PS.Captured (S);
   end Byte_By_Byte;

   --  Assert that every split of Input (one slice, byte by byte, and split at
   --  every offset) yields the same wire output, and return it.
   function Split_Invariant
     (Text : String;
      Mode : Data.Line_Ending_Mode := Data.Canonicalize) return String
   is
      Input : constant Octet_Array := PS.Bytes (Text);
      Whole : constant String := One_Slice (Input, Mode);
   begin
      Assert (Byte_By_Byte (Input, Mode) = Whole,
              "byte-by-byte equals one slice");
      for K in 0 .. Input'Length loop
         Assert (Split_At (Input, Mode, K) = Whole,
                 "split at offset" & Natural'Image (K) & " equals one slice");
      end loop;
      return Whole;
   end Split_Invariant;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-001: empty message is a single "." line.
   ---------------------------------------------------------------------------

   procedure Test_Empty (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Wire ("") = "." & CRLF, "empty -> .CRLF");
   end Test_Empty;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-002 / 003: final CRLF present vs absent.
   ---------------------------------------------------------------------------

   procedure Test_Final_Crlf (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Wire ("a" & CRLF & "b" & CRLF) = "a" & CRLF & "b" & CRLF
              & "." & CRLF, "final CRLF present: no extra CRLF added");
      Assert (Wire ("a" & CRLF & "b") = "a" & CRLF & "b" & CRLF & "." & CRLF,
              "final CRLF absent: one CRLF added before .CRLF");
   end Test_Final_Crlf;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-004 / 005 / 006: LF-only, CR-only, mixed endings.
   ---------------------------------------------------------------------------

   procedure Test_Line_Endings (T : in out Fixture) is
      pragma Unreferenced (T);
      Expected : constant String :=
        "a" & CRLF & "b" & CRLF & "c" & CRLF & "d" & CRLF & "." & CRLF;
   begin
      Assert (Wire ("a" & ASCII.LF & "b" & ASCII.LF & "c" & ASCII.LF & "d")
              = Expected, "bare LF canonicalized");
      Assert (Wire ("a" & ASCII.CR & "b" & ASCII.CR & "c" & ASCII.CR & "d")
              = Expected, "bare CR canonicalized");
      Assert (Wire ("a" & CRLF & "b" & ASCII.LF & "c" & ASCII.CR & "d")
              = Expected, "mixed endings canonicalized");
   end Test_Line_Endings;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-007: dot-prefixed lines are stuffed.
   ---------------------------------------------------------------------------

   procedure Test_Dot_Stuffing (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      --  "." -> "..", ".foo" -> "..foo", "..x" -> "...x".
      Assert (Wire ("." & CRLF & ".foo" & CRLF & ".." & "x" & CRLF)
              = ".." & CRLF & "..foo" & CRLF & "..." & "x" & CRLF & "." & CRLF,
              "dot lines stuffed");
   end Test_Dot_Stuffing;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-008: a message beginning with '.' (first line stuffed).
   ---------------------------------------------------------------------------

   procedure Test_Leading_Dot (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Wire (".") = ".." & CRLF & "." & CRLF,
              "single dot body stuffed then terminated");
   end Test_Leading_Dot;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-009: split invariance across every offset (rich fixture).
   ---------------------------------------------------------------------------

   procedure Test_Split_Invariance (T : in out Fixture) is
      pragma Unreferenced (T);
      W : constant String :=
        Split_Invariant
          ("head" & CRLF & "." & ASCII.CR & ".tail" & ASCII.LF & "end");
   begin
      Assert (W (W'Last - 2 .. W'Last) = "." & CRLF, "ends with .CRLF");
      Assert (W (W'Last - 4 .. W'Last) = CRLF & "." & CRLF,
              "ends with CRLF.CRLF");
   end Test_Split_Invariance;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-010: a CR ending one chunk, LF starting the next -> one CRLF.
   ---------------------------------------------------------------------------

   procedure Test_Crlf_Across_Boundary (T : in out Fixture) is
      pragma Unreferenced (T);
      Input : constant Octet_Array := PS.Bytes ("a" & ASCII.CR & ASCII.LF & "b");
      Whole : constant String := "a" & CRLF & "b" & CRLF & "." & CRLF;
   begin
      --  Split exactly between the CR and the LF (offset 2).
      Assert (Split_At (Input, Data.Canonicalize, 2) = Whole,
              "CR|LF across a boundary collapses to one CRLF");
      Assert (One_Slice (Input, Data.Canonicalize) = Whole, "same as one slice");
   end Test_Crlf_Across_Boundary;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-011: a long line is transformed without imposing a limit.
   ---------------------------------------------------------------------------

   procedure Test_Long_Line (T : in out Fixture) is
      pragma Unreferenced (T);
      Long : constant String (1 .. 5_000) := [others => 'x'];
      W    : constant String := Wire (Long & CRLF);
   begin
      Assert (W = Long & CRLF & "." & CRLF, "long line passes through");
   end Test_Long_Line;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-012: Assume_Crlf still dot-stuffs but does not canonicalize.
   ---------------------------------------------------------------------------

   procedure Test_Assume_Crlf (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Assert (Wire ("a" & CRLF & ".b" & CRLF, Data.Assume_Crlf)
              = "a" & CRLF & "..b" & CRLF & "." & CRLF,
              "assume-crlf dot-stuffs a line-leading dot");
      --  A bare LF is passed through unchanged (not canonicalized).
      Assert (Wire ("a" & ASCII.LF & "b", Data.Assume_Crlf)
              = "a" & ASCII.LF & "b" & CRLF & "." & CRLF,
              "assume-crlf passes a bare LF through");
   end Test_Assume_Crlf;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-013: the pure per-octet core stuffs a line-leading dot.
   ---------------------------------------------------------------------------

   procedure Test_Pure_Core (T : in out Fixture) is
      pragma Unreferenced (T);
      St  : Data.Dot_State;
      Res : Data.Step_Result;
   begin
      Data.Transform_Byte (St, Data.Assume_Crlf, Data.Dot_Octet, Res);
      Assert (Res.Count = 2
              and then Res.Data (1) = Data.Dot_Octet
              and then Res.Data (2) = Data.Dot_Octet,
              "a line-leading dot yields two dots");
      Assert (not St.At_Line_Start, "no longer at line start after a dot");
   end Test_Pure_Core;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-014: cancellation at each progress state reports failure.
   ---------------------------------------------------------------------------

   procedure Test_Cancellation (T : in out Fixture) is
      pragma Unreferenced (T);
      S  : PS.Capturing_Sink;
      Ok : Boolean;
   begin
      --  Cancel before any feed (Not_Started).
      declare
         Tr : Data.Transformer := Data.Init;
      begin
         Data.Cancel (Tr);
         Data.Feed (Tr, PS.Bytes ("abc"), S, Ok);
         Assert (not Ok and then Data.Is_Cancelled (Tr),
                 "feed on a cancelled transformer fails");
      end;
      --  Cancel mid-body, then Finish.
      declare
         Tr : Data.Transformer := Data.Init;
      begin
         Data.Feed (Tr, PS.Bytes ("abc" & CRLF), S, Ok);
         Assert (Ok and then Data.Progress (Tr) = Data.In_Body, "in body");
         Data.Cancel (Tr);
         Data.Finish (Tr, S, Ok);
         Assert (not Ok, "finish on a cancelled transformer fails");
      end;
   end Test_Cancellation;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-015: sink failure at each output position is reported cleanly.
   ---------------------------------------------------------------------------

   procedure Test_Sink_Failure (T : in out Fixture) is
      pragma Unreferenced (T);
      Input : constant Octet_Array :=
        PS.Bytes (".line1" & CRLF & "line2" & ASCII.LF & "x");
      Total : constant Natural := One_Slice (Input, Data.Canonicalize)'Length;
   begin
      for Budget in 0 .. Total - 1 loop
         declare
            FS : PS.Failing_Sink := PS.Make_Failing (Budget);
            Tr : Data.Transformer := Data.Init (Data.Canonicalize);
            Ok : Boolean;
         begin
            Data.Feed (Tr, Input, FS, Ok);
            if Ok then
               Data.Finish (Tr, FS, Ok);
            end if;
            Assert (not Ok, "budget" & Natural'Image (Budget) & " must fail");
            Assert (Data.Has_Failed (Tr), "transformer marks failure");
            Assert (PS.Accepted_By (FS) <= Budget, "never over-accepts");
         end;
      end loop;
      --  With the exact budget, the whole payload goes through.
      declare
         FS : PS.Failing_Sink := PS.Make_Failing (Total);
         Tr : Data.Transformer := Data.Init (Data.Canonicalize);
         Ok : Boolean;
      begin
         Data.Feed (Tr, Input, FS, Ok);
         Assert (Ok, "feed ok at full budget");
         Data.Finish (Tr, FS, Ok);
         Assert (Ok, "finish ok at full budget");
      end;
   end Test_Sink_Failure;

   ---------------------------------------------------------------------------
   --  SMTP-DATA-016: end-to-end through the scripted server -- the captured,
   --  dot-unstuffed body equals the (CRLF-terminated) original.
   ---------------------------------------------------------------------------

   procedure Roundtrip (Original : String) is
      C      : aliased SS.Scripted_Connection;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ESMTP"))
        & SS.On_Command (SS.Prefix ("MAIL"), SS.Line (250, "OK"))
        & SS.On_Command (SS.Prefix ("RCPT"), SS.Line (250, "OK"))
        & SS.On_Data (SS.Prefix ("DATA"), SS.Line (354, "Go"),
                      SS.Line (250, "Queued"));
      P    : R.Reply_Parser := R.New_Parser (Def);
      Stat : R.Parse_Status;
      Sink : PS.Connection_Sink := (Conn => C'Unchecked_Access);
      Ok   : Boolean;

      procedure Send (Text : String) is
      begin
         Sink.Put (PS.Bytes (Text), Ok);
         Assert (Ok, "send " & Text (Text'First .. Text'First));
      end Send;
   begin
      SS.Open (C, Script);
      PS.Drive_Reply (C, P, Stat);                       --  greeting
      R.Reset (P);
      Send ("MAIL FROM:<a@x>" & CRLF);
      PS.Drive_Reply (C, P, Stat);
      R.Reset (P);
      Send ("RCPT TO:<b@y>" & CRLF);
      PS.Drive_Reply (C, P, Stat);
      R.Reset (P);
      Send ("DATA" & CRLF);
      PS.Drive_Reply (C, P, Stat);

      --  Stream the transformed body straight to the connection.
      declare
         DT : Data.Transformer := Data.Init (Data.Canonicalize);
      begin
         Data.Feed (DT, PS.Bytes (Original), Sink, Ok);
         Assert (Ok, "feed to connection ok");
         Data.Finish (DT, Sink, Ok);
         Assert (Ok, "finish to connection ok");
      end;

      R.Reset (P);
      PS.Drive_Reply (C, P, Stat);
      Assert (R.Code (R.Current_Reply (P)) = 250, "250 after body");
      Assert (SS.Data_Body (C) = Original,
              "captured body equals the original");
   end Roundtrip;

   procedure Test_End_To_End (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Roundtrip ("Subject: t" & CRLF & CRLF & "Hello" & CRLF);
      Roundtrip (".dotted" & CRLF & "..double" & CRLF);
      Roundtrip ("");   --  empty message round-trips to empty
   end Test_End_To_End;

   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-001: empty message is a single dot line", Test_Empty'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-002/003: final CRLF present vs absent",
         Test_Final_Crlf'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-004/005/006: LF-only, CR-only, mixed endings",
         Test_Line_Endings'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-007: dot-prefixed lines stuffed", Test_Dot_Stuffing'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-008: message beginning with a dot", Test_Leading_Dot'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-009: split invariance across every offset",
         Test_Split_Invariance'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-010: CR|LF across a buffer boundary",
         Test_Crlf_Across_Boundary'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-011: long line", Test_Long_Line'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-012: assume-crlf mode", Test_Assume_Crlf'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-013: pure per-octet core", Test_Pure_Core'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-014: cancellation at each state",
         Test_Cancellation'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-015: sink failure at each output position",
         Test_Sink_Failure'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-DATA-016: end-to-end round-trip through the server",
         Test_End_To_End'Access));
   end Add_Tests;

end Data_Tests;
