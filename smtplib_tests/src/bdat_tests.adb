with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Limits;
with Smtplib.Protocol.Bdat;
with Smtplib.Protocol_Replies;

with Protocol_Support;
with Scripted_Servers;

package body Bdat_Tests is

   use Smtplib;
   package Bdat renames Smtplib.Protocol.Bdat;
   package PS renames Protocol_Support;
   package R renames Smtplib.Protocol_Replies;
   package SS renames Scripted_Servers;

   use type Bdat.Send_Outcome;
   use type SS.Script;

   Def : constant Smtplib.Limits.Resource_Limits :=
     Smtplib.Limits.Conservative_Defaults;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   ---------------------------------------------------------------------------
   --  BDAT-001: exact-length framing into chunks, LAST on the final one.
   ---------------------------------------------------------------------------

   procedure Test_Framing (T : in out Fixture) is
      pragma Unreferenced (T);
      S       : PS.Capturing_Sink;
      Ok      : Boolean;
      Emitted : Octet_Count;
   begin
      --  "hello" in chunks of 2: 2, 2, then 1 LAST.
      Bdat.Frame (PS.Bytes ("hello"), 2, S, Ok, Emitted);
      Assert (Ok, "framing succeeds");
      Assert (Emitted = 5, "emitted equals declared total");
      Assert (PS.Captured (S) =
              "BDAT 2" & CRLF & "he"
              & "BDAT 2" & CRLF & "ll"
              & "BDAT 1 LAST" & CRLF & "o",
              "exact multi-chunk framing");
      Assert (Bdat.Chunk_Count (5, 2) = 3, "three chunks");
   end Test_Framing;

   ---------------------------------------------------------------------------
   --  BDAT-002: a single chunk when the whole message fits.
   ---------------------------------------------------------------------------

   procedure Test_Single_Chunk (T : in out Fixture) is
      pragma Unreferenced (T);
      S       : PS.Capturing_Sink;
      Ok      : Boolean;
      Emitted : Octet_Count;
   begin
      Bdat.Frame (PS.Bytes ("payload"), 4096, S, Ok, Emitted);
      Assert (Ok and then Emitted = 7, "one chunk emitted");
      Assert (PS.Captured (S) = "BDAT 7 LAST" & CRLF & "payload",
              "single LAST chunk");
      Assert (PS.To_String (Bdat.Header (7, Last => True))
              = "BDAT 7 LAST" & CRLF, "header helper");
   end Test_Single_Chunk;

   ---------------------------------------------------------------------------
   --  BDAT-003: a zero-length message is a single "BDAT 0 LAST".
   ---------------------------------------------------------------------------

   procedure Test_Zero_Length (T : in out Fixture) is
      pragma Unreferenced (T);
      S       : PS.Capturing_Sink;
      Ok      : Boolean;
      Emitted : Octet_Count;
      Empty   : constant Octet_Array (1 .. 0) := [others => 0];
   begin
      Bdat.Frame (Empty, 512, S, Ok, Emitted);
      Assert (Ok and then Emitted = 0, "nothing emitted for an empty message");
      Assert (PS.Captured (S) = "BDAT 0 LAST" & CRLF, "BDAT 0 LAST");
      Assert (Bdat.Chunk_Count (0, 512) = 1, "one chunk for empty");
   end Test_Zero_Length;

   ---------------------------------------------------------------------------
   --  BDAT-004: binary payload is opaque -- dots and CRs pass through.
   ---------------------------------------------------------------------------

   procedure Test_Opaque (T : in out Fixture) is
      pragma Unreferenced (T);
      S       : PS.Capturing_Sink;
      Ok      : Boolean;
      Emitted : Octet_Count;
      Payload : constant String := "." & ASCII.CR & "." & ASCII.LF & "..";
   begin
      Bdat.Frame (PS.Bytes (Payload), 4096, S, Ok, Emitted);
      Assert (Ok, "opaque framing ok");
      Assert (PS.Captured (S) =
              "BDAT" & Integer'Image (Payload'Length) & " LAST" & CRLF & Payload,
              "no dot-stuffing, no CRLF canonicalization");
   end Test_Opaque;

   ---------------------------------------------------------------------------
   --  Correlated-send driver.
   ---------------------------------------------------------------------------

   --  Build a greeting + N BDAT-answering steps (each replying Reply_Code).
   function Chunked_Script
     (Chunks : Positive; Reply_Code : Positive) return SS.Script
   is
      Result : SS.Script := SS.Empty_Script & SS.Speak (SS.Line (220, "ESMTP"));
   begin
      for I in 1 .. Chunks loop
         Result := Result
           & SS.On_Bdat (SS.Prefix ("BDAT"), SS.Line (Reply_Code, "Chunk ok"));
      end loop;
      return Result;
   end Chunked_Script;

   ---------------------------------------------------------------------------
   --  BDAT-005: correlated send -- every chunk gets one reply; body captured.
   ---------------------------------------------------------------------------

   procedure Test_Correlated_Send (T : in out Fixture) is
      pragma Unreferenced (T);
      Message : constant String := "chunk-correlated payload!";  --  25 octets
      Chunks  : constant Positive := Bdat.Chunk_Count (Message'Length, 8);
      C       : aliased SS.Scripted_Connection;
      P       : aliased R.Reply_Parser := R.New_Parser (Def);
      Stat    : R.Parse_Status;
      Sink    : PS.Connection_Sink := (Conn => C'Unchecked_Access);
      Ack     : PS.Conn_Acknowledger :=
        (Conn => C'Unchecked_Access, Parser => P'Unchecked_Access);
      Outcome : Bdat.Send_Outcome;
      Emitted : Octet_Count;
   begin
      SS.Open (C, Chunked_Script (Chunks, 250));
      PS.Drive_Reply (C, P, Stat);                    --  greeting
      Bdat.Send_Message (PS.Bytes (Message), 8, Sink, Ack, Outcome, Emitted);
      Assert (Outcome = Bdat.All_Accepted, "all chunks accepted");
      Assert (Emitted = Message'Length, "emitted equals message length");
      Assert (SS.Bdat_Payload (C) = Message, "server reassembled the message");
   end Test_Correlated_Send;

   ---------------------------------------------------------------------------
   --  BDAT-006: a rejected chunk stops the send.
   ---------------------------------------------------------------------------

   procedure Test_Chunk_Rejected (T : in out Fixture) is
      pragma Unreferenced (T);
      C       : aliased SS.Scripted_Connection;
      P       : aliased R.Reply_Parser := R.New_Parser (Def);
      Stat    : R.Parse_Status;
      Sink    : PS.Connection_Sink := (Conn => C'Unchecked_Access);
      Ack     : PS.Conn_Acknowledger :=
        (Conn => C'Unchecked_Access, Parser => P'Unchecked_Access);
      Outcome : Bdat.Send_Outcome;
      Emitted : Octet_Count;
      Script  : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ESMTP"))
        & SS.On_Bdat (SS.Prefix ("BDAT"), SS.Line (552, "Too big"));
   begin
      SS.Open (C, Script);
      PS.Drive_Reply (C, P, Stat);                    --  greeting
      --  "abc" in chunks of 2: the first chunk (not LAST) is rejected.
      Bdat.Send_Message (PS.Bytes ("abc"), 2, Sink, Ack, Outcome, Emitted);
      Assert (Outcome = Bdat.Chunk_Rejected, "send stops on rejection");
   end Test_Chunk_Rejected;

   ---------------------------------------------------------------------------
   --  BDAT-007: loss after the LAST payload but before the reply is unknown.
   ---------------------------------------------------------------------------

   procedure Test_Ack_Unknown (T : in out Fixture) is
      pragma Unreferenced (T);
      C       : aliased SS.Scripted_Connection;
      P       : aliased R.Reply_Parser := R.New_Parser (Def);
      Stat    : R.Parse_Status;
      Sink    : PS.Connection_Sink := (Conn => C'Unchecked_Access);
      Ack     : PS.Conn_Acknowledger :=
        (Conn => C'Unchecked_Access, Parser => P'Unchecked_Access);
      Outcome : Bdat.Send_Outcome;
      Emitted : Octet_Count;
      --  The server consumes the LAST chunk but never sends a reply.
      Script  : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ESMTP"))
        & SS.On_Bdat (SS.Prefix ("BDAT"), Reply => "");
   begin
      SS.Open (C, Script);
      PS.Drive_Reply (C, P, Stat);                    --  greeting
      Bdat.Send_Message (PS.Bytes ("data"), 512, Sink, Ack, Outcome, Emitted);
      Assert (Outcome = Bdat.Ack_Unknown, "acceptance is unknown after loss");
      Assert (Emitted = 4, "the LAST payload was fully emitted");
   end Test_Ack_Unknown;

   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test (Caller.Create
        ("BDAT-001: exact-length multi-chunk framing", Test_Framing'Access));
      Suite.Add_Test (Caller.Create
        ("BDAT-002: single chunk", Test_Single_Chunk'Access));
      Suite.Add_Test (Caller.Create
        ("BDAT-003: zero-length final chunk", Test_Zero_Length'Access));
      Suite.Add_Test (Caller.Create
        ("BDAT-004: opaque binary payload", Test_Opaque'Access));
      Suite.Add_Test (Caller.Create
        ("BDAT-005: correlated send, body reassembled",
         Test_Correlated_Send'Access));
      Suite.Add_Test (Caller.Create
        ("BDAT-006: chunk rejection stops the send",
         Test_Chunk_Rejected'Access));
      Suite.Add_Test (Caller.Create
        ("BDAT-007: loss after LAST is unknown acceptance",
         Test_Ack_Unknown'Access));
   end Add_Tests;

end Bdat_Tests;
