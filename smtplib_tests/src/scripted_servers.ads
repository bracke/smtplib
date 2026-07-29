--  Scripted_Servers -- an in-memory, deterministic scripted SMTP server and the
--  connection double that drives it (section 50).
--
--  This is the reusable test harness every downstream phase's tests build on. It
--  is synchronous and tasking-free: nothing sleeps and nothing races. A Script
--  is an ordered list of Steps describing what the server does -- speak a
--  greeting, wait for a matching command and answer it, run a STARTTLS or
--  authentication or DATA exchange, or hang up. A Scripted_Connection implements
--  Smtplib.Network.Connections.Connection over that script: the client's
--  Write_All feeds command bytes into the script engine, and Read returns the
--  bytes the engine has staged, in configurable fragments, so a reply parser is
--  exercised across arbitrary read boundaries.
--
--  Time is modelled, not waited. A step may stage its reply with a delay: the
--  reply's bytes become readable only once a test clock (a Manual_Clock) has
--  advanced past the release instant. That makes "delayed reply", "slow peer",
--  and "timeout" behaviours fully deterministic -- the test advances the clock
--  to release bytes or lets a deadline lapse to force a timeout, with no real
--  waiting. STARTTLS flips an in-memory flag (no real crypto); DATA, BDAT, and
--  authentication responses are captured for the test to assert on.
with Smtplib;
with Smtplib.Text;
with Smtplib.Network;
with Smtplib.Network.Connections;

package Scripted_Servers is

   use Smtplib;

   package Net renames Smtplib.Network;
   package Conns renames Smtplib.Network.Connections;

   --  A CRLF pair, the SMTP line terminator, for building reply text.
   CRLF : constant String := ASCII.CR & ASCII.LF;

   --  Storage ceilings for the harness (all bounded, no growth).
   Max_Reply_Bytes    : constant := 1_024;
   Max_Match_Text     : constant := 128;
   Max_Steps          : constant := 32;
   Max_Input          : constant := 16_384;
   Max_Output_Chunks  : constant := 48;
   Max_Body_Bytes     : constant := 8_192;
   Max_Auth_Responses : constant := 8;
   Max_Auth_Length    : constant := 512;

   ---------------------------------------------------------------------------
   --  Reply-building helpers
   ---------------------------------------------------------------------------

   --  A final reply line: "NNN<space>Text<CRLF>".
   --  @param Code The three-digit reply code.
   --  @param Text The line text (without code or terminator).
   --  @return The rendered final line.
   function Line (Code : Positive; Text : String) return String;

   --  A continuation reply line: "NNN-Text<CRLF>".
   --  @param Code The three-digit reply code.
   --  @param Text The line text (without code or terminator).
   --  @return The rendered continuation line.
   function Cont (Code : Positive; Text : String) return String;

   ---------------------------------------------------------------------------
   --  Command matchers
   ---------------------------------------------------------------------------

   --  A regex-free predicate over a command line (terminator already removed).
   --  Must be a library-level function so it can be stored in a matcher.
   type Command_Predicate is access function (Line : String) return Boolean;

   --  A typed matcher deciding whether a client command line satisfies a step.
   type Command_Matcher is private;

   --  A matcher that accepts any command line.
   function Match_Anything return Command_Matcher;

   --  A matcher that accepts a line equal to Text.
   --  @param Text The exact expected line.
   --  @return The exact matcher.
   function Exact (Text : String) return Command_Matcher
     with Pre => Text'Length <= Max_Match_Text;

   --  A matcher that accepts a line beginning with Text (case-sensitive).
   --  @param Text The expected prefix (for example "MAIL FROM:").
   --  @return The prefix matcher.
   function Prefix (Text : String) return Command_Matcher
     with Pre => Text'Length <= Max_Match_Text;

   --  A matcher that accepts a line for which Pred returns True.
   --  @param Pred The predicate to apply.
   --  @return The predicate matcher.
   function Satisfies (Pred : Command_Predicate) return Command_Matcher;

   --  Whether a matcher accepts a given command line.
   --  @param M The matcher.
   --  @param Command The command line (without terminator).
   --  @return True when M accepts Command.
   function Matches (M : Command_Matcher; Command : String) return Boolean;

   ---------------------------------------------------------------------------
   --  Steps
   ---------------------------------------------------------------------------

   --  One scripted server action.
   type Step is private;

   --  The server speaks unprompted: it stages Reply as soon as the step is
   --  reached, before the client sends anything. Used for the greeting and for
   --  unsolicited replies. Reply is delivered across Fragments reads; when
   --  Delay_By is non-zero, fragment k is released only once the clock has
   --  advanced Delay_By * k past the moment it was staged (Fragments > 1 with a
   --  delay models a slow peer).
   --  @param Reply The raw reply bytes (may be multiline; include CRLFs).
   --  @param Fragments How many reads the reply is spread across.
   --  @param Delay_By Per-fragment release delay (0.0 = immediate).
   --  @return The Speak step.
   function Speak
     (Reply     : String;
      Fragments : Positive  := 1;
      Delay_By  : Duration  := 0.0) return Step
     with Pre => Reply'Length <= Max_Reply_Bytes;

   --  Wait for a command line matching Matcher, then stage Reply. If Capture is
   --  set, the matched client line is recorded as a response (this is how an
   --  authentication round is scripted: the previous reply is the 334 challenge
   --  and the captured line is the client's base64 answer). If Then_Close is
   --  set, the connection is closed once the reply has been drained (models a
   --  421 shutdown, or premature closure when Reply is partial). Fragments and
   --  Delay_By behave as for Speak.
   --  @param Matcher The command the step waits for.
   --  @param Reply The reply to stage on a match.
   --  @param Fragments How many reads the reply is spread across.
   --  @param Delay_By Per-fragment release delay.
   --  @param Capture Whether to record the matched line as a response.
   --  @param Then_Close Whether to close after the reply drains.
   --  @return The command/reply step.
   function On_Command
     (Matcher    : Command_Matcher;
      Reply      : String;
      Fragments  : Positive  := 1;
      Delay_By   : Duration  := 0.0;
      Capture    : Boolean   := False;
      Then_Close : Boolean   := False) return Step
     with Pre => Reply'Length <= Max_Reply_Bytes;

   --  Capture the client's next line (an authentication response) and answer it
   --  with Reply. Shorthand for On_Command (Match_Anything, Reply, Capture).
   --  @param Reply The reply to stage after capturing the line.
   --  @return The response-capturing step.
   function Expect_Response (Reply : String) return Step
     with Pre => Reply'Length <= Max_Reply_Bytes;

   --  Wait for a STARTTLS command, stage Reply, and flip the in-memory
   --  tls-active flag. No real cryptography; post-STARTTLS behaviour is scripted
   --  by the following steps.
   --  @param Matcher The command matched (defaults to a STARTTLS prefix).
   --  @param Reply The reply to stage before flipping TLS.
   --  @return The STARTTLS step.
   function On_Starttls
     (Matcher : Command_Matcher := Match_Anything;
      Reply   : String := "") return Step
     with Pre => Reply'Length <= Max_Reply_Bytes;

   --  Wait for a DATA command, stage Intermediate (the 354), capture the
   --  dot-unstuffed message body the client sends up to the "." line, then stage
   --  Final. If Then_Close is set, the connection closes after the body without
   --  a final reply (models final-reply loss).
   --  @param Matcher The command matched (defaults to a DATA prefix).
   --  @param Intermediate The 354 continuation reply.
   --  @param Final The final reply after the body.
   --  @param Then_Close Whether to drop the connection instead of Final.
   --  @return The DATA-exchange step.
   function On_Data
     (Matcher      : Command_Matcher := Match_Anything;
      Intermediate : String := "";
      Final        : String := "";
      Then_Close   : Boolean := False) return Step
     with Pre => Intermediate'Length <= Max_Reply_Bytes
                 and then Final'Length <= Max_Reply_Bytes;

   --  Wait for a BDAT command, read the announced number of payload octets,
   --  capture them, then stage Reply. If Then_Close is set, the connection is
   --  closed once the whole chunk has been received instead of replying (models
   --  a close after BDAT LAST -- final-reply loss on the chunking path).
   --  @param Matcher The command matched (defaults to a BDAT prefix).
   --  @param Reply The reply after the chunk is captured.
   --  @param Then_Close Whether to drop the connection instead of replying.
   --  @return The BDAT-exchange step.
   function On_Bdat
     (Matcher    : Command_Matcher := Match_Anything;
      Reply      : String := "";
      Then_Close : Boolean := False) return Step
     with Pre => Reply'Length <= Max_Reply_Bytes;

   --  Close the connection unconditionally when this step is reached.
   --  @return The hang-up step.
   function Hang_Up return Step;

   ---------------------------------------------------------------------------
   --  Scripts
   ---------------------------------------------------------------------------

   --  An ordered, bounded list of steps.
   type Script is private;

   --  The empty script.
   Empty_Script : constant Script;

   --  Append a step to a script (the fluent builder). If the script is full the
   --  step is dropped and the script is returned unchanged.
   --  @param Left The script so far.
   --  @param Right The step to append.
   --  @return The extended script.
   function "&" (Left : Script; Right : Step) return Script;

   ---------------------------------------------------------------------------
   --  The scripted connection
   ---------------------------------------------------------------------------

   --  An in-memory connection driven by a script. Limited: single owner.
   type Scripted_Connection is new Conns.Connection with private;

   --  Bind a connection to a script. The connection carries its own monotonic
   --  time, so no external clock is needed: the test advances it with Advance
   --  and trips cancellation with Cancel, keeping every timing decision local
   --  and deterministic. Deadline is the read/write deadline (against the
   --  connection's own time, which starts at Net.Epoch); Read_Fragment caps how
   --  many octets a single Read returns (exercising reply-parser fragmentation);
   --  Accept_Budget caps how many octets Write_All will accept in total before
   --  reporting a short write (fault injection). Leading unprompted steps are
   --  staged immediately.
   --  @param Conn The connection to initialise.
   --  @param Steps The script to run.
   --  @param Deadline The read/write deadline (relative to Net.Epoch).
   --  @param Read_Fragment The maximum octets one Read returns.
   --  @param Accept_Budget The total octets Write_All will accept.
   procedure Open
     (Conn          : out Scripted_Connection;
      Steps         : Script;
      Deadline      : Net.Deadline := Net.No_Deadline;
      Read_Fragment : Positive := Positive'Last;
      Accept_Budget : Natural := Natural'Last);

   --  Advance the connection's monotonic time, releasing any delayed fragments
   --  now due and expiring the deadline once it is reached. No wall-clock wait.
   --  @param Conn The connection, advanced in place.
   --  @param Span The non-negative span to advance by.
   procedure Advance (Conn : in out Scripted_Connection; Span : Duration)
     with Pre => Span >= 0.0;

   --  Trip the connection's cancellation, so subsequent reads and writes report
   --  a cancelled status.
   --  @param Conn The connection, cancelled in place.
   procedure Cancel (Conn : in out Scripted_Connection);

   overriding procedure Read
     (Conn   : in out Scripted_Connection;
      Into   : out Octet_Array;
      Last   : out Natural;
      Result : out Conns.Read_Status);

   overriding procedure Write_All
     (Conn   : in out Scripted_Connection;
      Data   : Octet_Array;
      Result : out Conns.Write_Result);

   overriding procedure Close (Conn : in out Scripted_Connection);

   --  Whether STARTTLS has flipped the in-memory tls-active flag.
   function Is_Tls_Active (Conn : Scripted_Connection) return Boolean;

   --  Whether the connection has been closed (by Close or a scripted hang-up).
   function Is_Closed (Conn : Scripted_Connection) return Boolean;

   --  The most recently captured, dot-unstuffed DATA body as text.
   function Data_Body (Conn : Scripted_Connection) return String;

   --  How many authentication responses were captured.
   function Auth_Response_Count (Conn : Scripted_Connection) return Natural;

   --  A captured base64 authentication response (one-based).
   function Auth_Response
     (Conn : Scripted_Connection; Index : Positive) return String
     with Pre => Index <= Auth_Response_Count (Conn);

   --  The captured BDAT payload as text.
   function Bdat_Payload (Conn : Scripted_Connection) return String;

   --  How many DATA transactions have completed on this connection (proves
   --  connection reuse across transactions).
   function Transaction_Count (Conn : Scripted_Connection) return Natural;

   --  How many scripted steps have not yet been reached.
   function Steps_Remaining (Conn : Scripted_Connection) return Natural;

   --  Whether the client sent a command that did not match the awaited step (a
   --  protocol violation from the script's point of view).
   function Saw_Unexpected (Conn : Scripted_Connection) return Boolean;

private

   package Reply_Text is new Smtplib.Text.Bounded (Max_Reply_Bytes);
   package Match_Store is new Smtplib.Text.Bounded (Max_Match_Text);
   package Auth_Text is new Smtplib.Text.Bounded (Max_Auth_Length);

   type Match_Kind is (Match_Any, Match_Exact, Match_Prefix, Match_Pred);

   type Command_Matcher (Kind : Match_Kind := Match_Any) is record
      case Kind is
         when Match_Any =>
            null;
         when Match_Exact | Match_Prefix =>
            Text : Match_Store.Bounded_String := Match_Store.Empty;
         when Match_Pred =>
            Pred : Command_Predicate := null;
      end case;
   end record;

   type Step_Kind is
     (Kind_Speak,
      Kind_Command,
      Kind_Starttls,
      Kind_Data,
      Kind_Bdat,
      Kind_Hang_Up);

   type Step is record
      Kind        : Step_Kind := Kind_Speak;
      Matcher     : Command_Matcher := (Kind => Match_Any);
      Reply       : Reply_Text.Bounded_String := Reply_Text.Empty;
      Final       : Reply_Text.Bounded_String := Reply_Text.Empty;
      Fragments   : Positive := 1;
      Delay_By    : Duration := 0.0;
      Capture     : Boolean := False;
      Close_After : Boolean := False;
   end record;

   subtype Step_Count is Natural range 0 .. Max_Steps;
   type Step_Array is array (Positive range 1 .. Max_Steps) of Step;

   type Script is record
      Count : Step_Count := 0;
      Items : Step_Array := [others => <>];
   end record;

   Empty_Script : constant Script := (Count => 0, Items => [others => <>]);

   --  Output is a ring of chunks, each with its own release instant, so
   --  fragmentation and per-fragment delays are expressed uniformly.
   type Out_Chunk is record
      Data       : Octet_Array (1 .. Max_Reply_Bytes) := [others => 0];
      Len        : Natural := 0;
      Pos        : Natural := 0;
      Release_At : Net.Monotonic_Instant := Net.Epoch;
   end record;

   type Chunk_Array is array (Positive range 1 .. Max_Output_Chunks) of Out_Chunk;

   type Engine_Mode is
     (Awaiting_Command, Collecting_Data, Collecting_Bdat);

   type Auth_Array is
     array (Positive range 1 .. Max_Auth_Responses) of Auth_Text.Bounded_String;

   type Scripted_Connection is new Conns.Connection with record
      Now           : Net.Monotonic_Instant := Net.Epoch;
      Deadline      : Net.Deadline := Net.No_Deadline;
      Cancelled     : Boolean := False;
      Read_Fragment : Positive := Positive'Last;
      Accept_Budget : Natural := Natural'Last;
      Accepted      : Natural := 0;

      Steps         : Script := (Count => 0, Items => [others => <>]);
      Next_Step     : Positive := 1;

      In_Buf        : Octet_Array (1 .. Max_Input) := [others => 0];
      In_Len        : Natural := 0;

      Chunks        : Chunk_Array := [others => <>];
      Head          : Positive := 1;
      Chunk_Count   : Natural := 0;

      Mode          : Engine_Mode := Awaiting_Command;
      Pending_Final : Reply_Text.Bounded_String := Reply_Text.Empty;
      Pending_Close : Boolean := False;
      Bdat_Remaining : Natural := 0;

      Body_Buf      : Octet_Array (1 .. Max_Body_Bytes) := [others => 0];
      Body_Len      : Natural := 0;
      Bdat_Buf      : Octet_Array (1 .. Max_Body_Bytes) := [others => 0];
      Bdat_Len      : Natural := 0;
      Auth          : Auth_Array := [others => Auth_Text.Empty];
      Auth_Count    : Natural := 0;
      Txn_Count     : Natural := 0;

      Tls_Active    : Boolean := False;
      Closed        : Boolean := False;
      Unexpected    : Boolean := False;
   end record;

end Scripted_Servers;
