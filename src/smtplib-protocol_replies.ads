--  Smtplib.Protocol_Replies -- immutable SMTP reply values and a streaming,
--  hostile-input-aware reply parser (section 12).
--
--  An SMTP reply is an immutable value: a three-digit code, a machine
--  classification derived from the code's first digit, a bounded list of text
--  lines, an optional enhanced status code (class.subject.detail), and the
--  preserved raw text octets. Protocol correctness never depends on the
--  human-readable reply text -- every decision a caller makes rests on the code
--  and the enhanced status, never on the message string (this keeps a hostile
--  or misconfigured server from steering the client through prose).
--
--  The parser is the security-critical part. It consumes untrusted server
--  octets arriving in arbitrary fragments through a bounded carry-state object,
--  exactly like the streaming base64 codec: feeding the same bytes as one chunk,
--  byte by byte, or split at any boundary yields an identical parse. It produces
--  a complete reply only once a full multiline reply has arrived and leaves any
--  bytes belonging to the next reply unconsumed, so a single read that carries
--  several pipelined replies is parsed one at a time. Every bound comes from the
--  supplied Resource_Limits and from this package's own storage ceilings, and
--  over-limit input is rejected as a structured error before any unbounded
--  accumulation.
with Smtplib.Errors;
with Smtplib.Limits;
with Smtplib.Results;

package Smtplib.Protocol_Replies is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Storage ceilings
   ---------------------------------------------------------------------------

   --  The most text lines a single reply value stores. A multiline reply with
   --  more lines than this is rejected rather than grown (invariant CORE-003).
   Max_Reply_Lines : constant := 64;

   --  The most text octets a single reply line stores.
   Max_Reply_Line_Length : constant := 1_000;

   --  The most preserved text octets an entire reply value stores across all
   --  its lines. This is the aggregate ceiling on a reply's raw text.
   Max_Raw_Reply_Size : constant := 8_192;

   ---------------------------------------------------------------------------
   --  Reply codes and classification
   ---------------------------------------------------------------------------

   --  A three-digit SMTP reply code. The first digit is 1 .. 5, so the domain
   --  is 100 .. 599; a numeric code outside this range is not a valid reply
   --  code and is rejected by the parser as malformed. Unknown-but-valid codes
   --  (for example 299) are accepted and classified as Nonstandard.
   subtype Reply_Code is Natural range 100 .. 599;

   --  The machine classification of a reply, derived solely from the first
   --  digit of the code. Nonstandard covers the 1xx preliminary class (unused
   --  in SMTP submission) and any other valid three-digit code with no standard
   --  meaning; it is never conflated with a positive or negative outcome.
   type Reply_Class is
     (Positive_Completion,     --  2xx: the command succeeded.
      Positive_Intermediate,   --  3xx: the command was accepted, send more.
      Transient_Negative,      --  4xx: temporary failure, retry may succeed.
      Permanent_Negative,      --  5xx: permanent failure, do not retry.
      Nonstandard);            --  1xx or another valid-but-nonstandard code.

   --  The classification of a reply code, from its first digit alone.
   --  @param Code The three-digit reply code.
   --  @return The class Code belongs to.
   function Classify (Code : Reply_Code) return Reply_Class
     with SPARK_Mode => On;

   ---------------------------------------------------------------------------
   --  Enhanced status codes (RFC 3463)
   ---------------------------------------------------------------------------

   --  An enhanced status code: a class (2, 4, or 5), a subject, and a detail,
   --  each a small non-negative integer. Present only when the reply text began
   --  with a "class.subject.detail" token whose class digit matched the reply
   --  code's class; otherwise the leading token is ordinary text and the reply
   --  carries no enhanced status.
   type Enhanced_Status is private;

   --  The class field (2, 4, or 5).
   --  @param Status The enhanced status to inspect.
   --  @return The class digit.
   function Status_Class (Status : Enhanced_Status) return Natural;

   --  The subject sub-code (0 .. 999).
   --  @param Status The enhanced status to inspect.
   --  @return The subject field.
   function Status_Subject (Status : Enhanced_Status) return Natural;

   --  The detail sub-code (0 .. 999).
   --  @param Status The enhanced status to inspect.
   --  @return The detail field.
   function Status_Detail (Status : Enhanced_Status) return Natural;

   --  The dotted "class.subject.detail" rendering (for example "5.7.1").
   --  @param Status The enhanced status to render.
   --  @return The canonical dotted decimal image.
   function Image (Status : Enhanced_Status) return String;

   ---------------------------------------------------------------------------
   --  The immutable reply value
   ---------------------------------------------------------------------------

   --  An immutable, bounded SMTP reply. Produced by the parser; read with the
   --  accessors below.
   type Reply is private;

   --  The reply code.
   --  @param R The reply to inspect.
   --  @return The three-digit code.
   function Code (R : Reply) return Reply_Code;

   --  The classification of the reply code.
   --  @param R The reply to inspect.
   --  @return The reply class.
   function Class (R : Reply) return Reply_Class;

   --  Whether the reply is a positive completion (2xx).
   --  @param R The reply to inspect.
   --  @return True when the class is Positive_Completion.
   function Is_Positive (R : Reply) return Boolean is
     (Class (R) = Positive_Completion);

   --  Whether the reply is a negative reply (4xx or 5xx).
   --  @param R The reply to inspect.
   --  @return True when the class is transient or permanent negative.
   function Is_Negative (R : Reply) return Boolean is
     (Class (R) in Transient_Negative | Permanent_Negative);

   --  How many text lines the reply carries (at least one).
   --  @param R The reply to inspect.
   --  @return The line count.
   function Line_Count (R : Reply) return Natural;

   --  The text of one line (the octets after the code and the separator, with
   --  the terminating CRLF removed).
   --  @param R The reply to inspect.
   --  @param Index The one-based line position.
   --  @return The line text as a String of preserved octets.
   function Line (R : Reply; Index : Positive) return String
     with Pre => Index <= Line_Count (R);

   --  The full reply text: every line joined by a single LF, octets preserved.
   --  This is diagnostic only -- no protocol decision depends on it.
   --  @param R The reply to inspect.
   --  @return The joined reply text.
   function Text (R : Reply) return String;

   --  Whether the reply carries a parsed enhanced status code.
   --  @param R The reply to inspect.
   --  @return True when an enhanced status is present.
   function Has_Enhanced_Status (R : Reply) return Boolean;

   --  The parsed enhanced status. Only valid when one is present.
   --  @param R The reply to inspect.
   --  @return The enhanced status value.
   function Enhanced_Status_Of (R : Reply) return Enhanced_Status
     with Pre => Has_Enhanced_Status (R);

   ---------------------------------------------------------------------------
   --  Streaming reply parser
   ---------------------------------------------------------------------------

   --  How strictly the multiline grammar is enforced. In Strict a continuation
   --  line whose code differs from the first line's code is rejected. In
   --  Compatible such a mismatch is tolerated: the final line's code is used and
   --  a warning is recorded.
   type Parse_Mode is (Strict, Compatible);

   --  The parser's current state.
   type Parse_Status is
     (Incomplete,   --  More octets are needed to finish the current reply.
      Complete,     --  A full reply is available through Current_Reply.
      Failed);      --  The input was malformed or truncated; see Failure.

   --  A bounded streaming reply parser. It carries the partial line, the reply
   --  under construction, and its bounds; it holds no unbounded storage.
   type Reply_Parser is private;

   --  A fresh parser bound by Limits, in the given mode. The phase labels any
   --  structured error the parser raises, so a session reading a later reply
   --  can attribute failures to the right operation phase.
   --  @param Limits The resource limits that bound this parser.
   --  @param Mode The multiline strictness mode.
   --  @param Phase The operation phase to stamp on errors.
   --  @return A parser ready to accept octets, in state Incomplete.
   function New_Parser
     (Limits : Smtplib.Limits.Resource_Limits;
      Mode   : Parse_Mode := Strict;
      Phase  : Smtplib.Errors.Operation_Phase :=
        Smtplib.Errors.Greeting_Phase) return Reply_Parser;

   --  Feed a chunk of server octets. The parser consumes bytes only up to the
   --  end of the first complete reply (or up to the offending byte on failure);
   --  any remaining bytes -- the start of the next reply -- are left for a later
   --  Feed after Reset. Consumed reports exactly how many leading octets of
   --  Input were taken. Requires the parser to still be accumulating.
   --  @param Parser The parser carry state, advanced in place.
   --  @param Input The chunk of octets from the connection.
   --  @param Consumed The number of leading octets of Input consumed.
   procedure Feed
     (Parser   : in out Reply_Parser;
      Input    : Smtplib.Octet_Array;
      Consumed : out Natural)
     with Pre  => Status (Parser) = Incomplete,
          Post => Consumed <= Input'Length;

   --  The parser's state.
   --  @param Parser The parser to inspect.
   --  @return Incomplete, Complete, or Failed.
   function Status (Parser : Reply_Parser) return Parse_Status;

   --  Whether a complete reply is available.
   --  @param Parser The parser to inspect.
   --  @return True when Status is Complete.
   function Reply_Ready (Parser : Reply_Parser) return Boolean is
     (Status (Parser) = Complete);

   --  The completed reply. Only valid when one is ready.
   --  @param Parser The parser to inspect.
   --  @return The parsed reply.
   function Current_Reply (Parser : Reply_Parser) return Reply
     with Pre => Reply_Ready (Parser);

   --  The structured failure. Only valid when the parser has failed.
   --  @param Parser The parser to inspect.
   --  @return The error describing the failure.
   function Failure (Parser : Reply_Parser) return Smtplib.Errors.Error
     with Pre => Status (Parser) = Failed;

   --  Whether a failure was caused by the connection closing in the middle of a
   --  reply (an incomplete reply) rather than by a malformed one. Meaningful
   --  only when Status is Failed.
   --  @param Parser The parser to inspect.
   --  @return True when the failure is a mid-reply closure.
   function Is_Incomplete (Parser : Reply_Parser) return Boolean;

   --  The warnings gathered so far (for example a Compatible-mode code
   --  mismatch).
   --  @param Parser The parser to inspect.
   --  @return The accumulated warning list.
   function Warnings (Parser : Reply_Parser) return Smtplib.Results.Warning_List;

   --  Signal that the connection was closed. If the parser was mid-reply this
   --  turns it into an incomplete failure (distinct from malformed); if nothing
   --  was buffered the parser stays Incomplete and the caller may treat it as a
   --  clean end of stream.
   --  @param Parser The parser carry state, updated in place.
   procedure Notify_Closed (Parser : in out Reply_Parser)
     with Pre => Status (Parser) = Incomplete;

   --  Clear a completed or failed parser back to accumulating, ready for the
   --  next reply on the same connection. Preserves the mode, phase, and bounds;
   --  discards the finished reply, any error, and the warning list.
   --  @param Parser The parser carry state, reset in place.
   procedure Reset (Parser : in out Reply_Parser)
     with Post => Status (Parser) = Incomplete;

private

   subtype Line_Index is Positive range 1 .. Max_Reply_Lines;
   subtype Line_Count_Range is Natural range 0 .. Max_Reply_Lines;
   subtype Raw_Index is Natural range 0 .. Max_Raw_Reply_Size;

   --  A half-open-free slice into a reply's raw octet buffer. An empty line has
   --  Last < First.
   type Line_Slice is record
      First : Positive := 1;
      Last  : Natural  := 0;
   end record;

   type Slice_Array is array (Line_Index) of Line_Slice;

   type Enhanced_Status is record
      Present : Boolean := False;
      Cls     : Natural := 0;
      Subject : Natural := 0;
      Detail  : Natural := 0;
   end record;

   type Reply is record
      The_Code  : Reply_Code       := 200;
      The_Class : Reply_Class      := Positive_Completion;
      Count     : Line_Count_Range := 0;
      Slices    : Slice_Array      := [others => <>];
      Raw_Len   : Raw_Index        := 0;
      Raw       : Smtplib.Octet_Array (1 .. Max_Raw_Reply_Size) :=
        [others => 0];
      Enh       : Enhanced_Status  := (others => <>);
   end record;

   function Status_Class (Status : Enhanced_Status) return Natural is
     (Status.Cls);
   function Status_Subject (Status : Enhanced_Status) return Natural is
     (Status.Subject);
   function Status_Detail (Status : Enhanced_Status) return Natural is
     (Status.Detail);

   function Code (R : Reply) return Reply_Code is (R.The_Code);
   function Class (R : Reply) return Reply_Class is (R.The_Class);
   function Line_Count (R : Reply) return Natural is (R.Count);
   function Has_Enhanced_Status (R : Reply) return Boolean is (R.Enh.Present);
   function Enhanced_Status_Of (R : Reply) return Enhanced_Status is (R.Enh);

   type Parser_Mode_State is (Accumulating, Ready, Broken);

   type Reply_Parser is record
      Mode       : Parse_Mode                        := Strict;
      Phase      : Smtplib.Errors.Operation_Phase    :=
        Smtplib.Errors.Greeting_Phase;
      Max_Line   : Natural                           := Max_Reply_Line_Length;
      Max_Lines  : Natural                           := Max_Reply_Lines;
      Max_Total  : Natural                           := Max_Raw_Reply_Size;

      State      : Parser_Mode_State                 := Accumulating;
      In_CR      : Boolean                           := False;
      Line_Len   : Natural                           := 0;
      Line_Buf   : Smtplib.Octet_Array (1 .. Max_Reply_Line_Length) :=
        [others => 0];

      Total      : Natural                           := 0;
      Expected   : Reply_Code                        := 200;
      Have_First : Boolean                           := False;

      Building   : Reply;
      Err        : Smtplib.Errors.Error;
      Incomplete : Boolean                           := False;
      Notes      : Smtplib.Results.Warning_List      :=
        Smtplib.Results.No_Warnings;
   end record;

   function Status (Parser : Reply_Parser) return Parse_Status is
     (case Parser.State is
         when Accumulating => Incomplete,
         when Ready         => Complete,
         when Broken        => Failed);

   function Current_Reply (Parser : Reply_Parser) return Reply is
     (Parser.Building);

   function Failure (Parser : Reply_Parser) return Smtplib.Errors.Error is
     (Parser.Err);

   function Is_Incomplete (Parser : Reply_Parser) return Boolean is
     (Parser.Incomplete);

   function Warnings
     (Parser : Reply_Parser) return Smtplib.Results.Warning_List is
     (Parser.Notes);

end Smtplib.Protocol_Replies;
