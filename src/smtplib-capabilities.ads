--  Smtplib.Capabilities -- an immutable EHLO capability snapshot as pure data
--  (section 13).
--
--  A Capability_Set is the parsed result of one EHLO response: which known
--  extension keywords the server advertised (with typed parameters where they
--  apply -- a numeric SIZE limit, an ordered AUTH mechanism list), plus every
--  unknown capability line preserved verbatim. Capability keyword tokens are
--  compared ASCII case-insensitively with an in-library fold that never touches
--  the C locale, and the snapshot preserves the server's line order.
--
--  A snapshot also records whether it was taken before or after STARTTLS and
--  carries a session-local generation number. Modelling STARTTLS as pure data:
--  after a successful STARTTLS the pre-TLS capabilities must be discarded and a
--  fresh generation issued -- After_Starttls parses the second EHLO into a new
--  snapshot whose generation is bumped and whose pre-TLS keywords are gone. The
--  live orchestration that drives this transition lands in a later phase; here
--  it is only the value transition.
with Smtplib.Errors;
with Smtplib.Limits;
with Smtplib.Results;
with Smtplib.Text;
with Smtplib.Protocol_Replies;

package Smtplib.Capabilities is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Storage ceilings
   ---------------------------------------------------------------------------

   --  The most capability entries a snapshot stores.
   Max_Capabilities : constant := 64;

   --  The most octets a single capability line stores.
   Max_Capability_Line : constant := 512;

   --  The aggregate octet ceiling for all preserved capability text.
   Max_Cap_Raw : constant := 8_192;

   --  The most AUTH mechanisms a snapshot stores.
   Max_Auth_Mechanisms : constant := 32;

   --  The most octets a single AUTH mechanism name stores.
   Max_Auth_Mech_Length : constant := 40;

   ---------------------------------------------------------------------------
   --  Known capability keywords
   ---------------------------------------------------------------------------

   --  The extension keywords the library recognizes. The first eleven carry
   --  submission-relevant semantics; the remainder are recognized but inert
   --  (they are advertised and can be queried, but drive no behavior).
   type Capability_Keyword is
     (Cap_Size,
      Cap_8bitmime,
      Cap_Smtputf8,
      Cap_Pipelining,
      Cap_Enhancedstatuscodes,
      Cap_Starttls,
      Cap_Auth,
      Cap_Dsn,
      Cap_Chunking,
      Cap_Binarymime,
      Cap_Requiretls,
      Cap_Help,
      Cap_Vrfy,
      Cap_Expn,
      Cap_Etrn);

   --  The canonical upper-case spelling of a keyword.
   --  @param Keyword The keyword to spell.
   --  @return Its canonical EHLO token.
   function Canonical (Keyword : Capability_Keyword) return String
     with SPARK_Mode => On;

   ---------------------------------------------------------------------------
   --  Generation numbers
   ---------------------------------------------------------------------------

   --  A session-local capability generation. Every re-negotiation (notably the
   --  post-STARTTLS EHLO) advances it, so a transaction prepared against one
   --  generation can be detected as stale after the capabilities change.
   type Generation_Number is range 0 .. 2 ** 31 - 1;

   ---------------------------------------------------------------------------
   --  The immutable snapshot
   ---------------------------------------------------------------------------

   --  An immutable capability snapshot.
   type Capability_Set is private;

   --  The empty snapshot: generation zero, pre-TLS, no capabilities. A sensible
   --  starting value before any EHLO has been parsed.
   Empty : constant Capability_Set;

   --  The snapshot's generation number.
   --  @param Set The snapshot to inspect.
   --  @return The generation.
   function Generation (Set : Capability_Set) return Generation_Number;

   --  The generation a successor snapshot should carry (one past this one).
   --  @param Set The snapshot to inspect.
   --  @return Generation (Set) + 1.
   function Next_Generation (Set : Capability_Set) return Generation_Number;

   --  Whether the snapshot was taken after a successful STARTTLS upgrade.
   --  @param Set The snapshot to inspect.
   --  @return True when it is a post-TLS snapshot.
   function Is_Post_Tls (Set : Capability_Set) return Boolean;

   --  Whether the server advertised a keyword.
   --  @param Set The snapshot to inspect.
   --  @param Keyword The keyword to test.
   --  @return True when the keyword is present.
   function Supports
     (Set : Capability_Set; Keyword : Capability_Keyword) return Boolean;

   --  Whether the server advertised SIZE with an explicit non-zero maximum.
   --  @param Set The snapshot to inspect.
   --  @return True when a numeric SIZE limit is available.
   function Has_Size_Limit (Set : Capability_Set) return Boolean;

   --  The advertised maximum message size in octets. Only valid when a numeric
   --  SIZE limit is available; SIZE advertised without a number (or with zero)
   --  means "supported, no fixed maximum" and is queried through Supports.
   --  @param Set The snapshot to inspect.
   --  @return The SIZE maximum.
   function Size_Limit (Set : Capability_Set) return Smtplib.Octet_Count
     with Pre => Has_Size_Limit (Set);

   --  How many AUTH mechanisms the server advertised (the first-seen union
   --  across any repeated AUTH lines).
   --  @param Set The snapshot to inspect.
   --  @return The mechanism count.
   function Auth_Mechanism_Count (Set : Capability_Set) return Natural;

   --  One advertised AUTH mechanism name, in first-seen order.
   --  @param Set The snapshot to inspect.
   --  @param Index The one-based mechanism position.
   --  @return The mechanism name as advertised.
   function Auth_Mechanism
     (Set : Capability_Set; Index : Positive) return String
     with Pre => Index <= Auth_Mechanism_Count (Set);

   --  Whether a named AUTH mechanism was advertised (ASCII case-insensitive).
   --  @param Set The snapshot to inspect.
   --  @param Name The mechanism name to test.
   --  @return True when the mechanism is present.
   function Has_Auth_Mechanism
     (Set : Capability_Set; Name : String) return Boolean;

   --  How many capability entries the snapshot preserved, in server order
   --  (known and unknown together).
   --  @param Set The snapshot to inspect.
   --  @return The entry count.
   function Entry_Count (Set : Capability_Set) return Natural;

   --  The verbatim text of one preserved capability line, in server order.
   --  @param Set The snapshot to inspect.
   --  @param Index The one-based entry position.
   --  @return The preserved line text.
   function Entry_Text (Set : Capability_Set; Index : Positive) return String
     with Pre => Index <= Entry_Count (Set);

   --  Whether the entry at Index is a recognized keyword.
   --  @param Set The snapshot to inspect.
   --  @param Index The one-based entry position.
   --  @return True when the entry is a known keyword.
   function Entry_Is_Known
     (Set : Capability_Set; Index : Positive) return Boolean
     with Pre => Index <= Entry_Count (Set);

   --  The keyword of a known entry. Only valid when the entry is known.
   --  @param Set The snapshot to inspect.
   --  @param Index The one-based entry position.
   --  @return The entry's keyword.
   function Entry_Keyword
     (Set : Capability_Set; Index : Positive) return Capability_Keyword
     with Pre => Index <= Entry_Count (Set)
                 and then Entry_Is_Known (Set, Index);

   ---------------------------------------------------------------------------
   --  Parsing
   ---------------------------------------------------------------------------

   --  The named result of parsing an EHLO response: on success it carries the
   --  snapshot, on failure a structured error, and either way a warning list.
   --  A bespoke result record (rather than an instance of the Operation_Result
   --  generic) because the success value is a private type of this package.
   type Parse_Outcome is private;

   --  Whether the parse succeeded.
   --  @param Outcome The outcome to inspect.
   --  @return True on success.
   function Is_Success (Outcome : Parse_Outcome) return Boolean;

   --  Whether the parse failed.
   --  @param Outcome The outcome to inspect.
   --  @return True on failure.
   function Is_Failure (Outcome : Parse_Outcome) return Boolean;

   --  The parsed snapshot. Only valid on success.
   --  @param Outcome The outcome to inspect.
   --  @return The capability snapshot.
   function Snapshot (Outcome : Parse_Outcome) return Capability_Set
     with Pre => Is_Success (Outcome);

   --  The failure error. Only valid on failure.
   --  @param Outcome The outcome to inspect.
   --  @return The structured error.
   function Error (Outcome : Parse_Outcome) return Smtplib.Errors.Error
     with Pre => Is_Failure (Outcome);

   --  The warnings gathered during the parse (present on success or failure).
   --  @param Outcome The outcome to inspect.
   --  @return The warning list.
   function Warnings
     (Outcome : Parse_Outcome) return Smtplib.Results.Warning_List;

   --  Parse an EHLO response into a snapshot. The first response line is the
   --  server greeting; lines two onward are capabilities. Duplicate rules: a
   --  repeated boolean keyword stays present (the first entry is kept and a
   --  warning is recorded); repeated AUTH lines union their mechanisms in
   --  first-seen order; a conflicting second SIZE value fails in Strict mode and
   --  is resolved to the smallest value with a warning in Compatible mode;
   --  unknown duplicates are all preserved. Over-limit lines are dropped with a
   --  warning rather than grown.
   --  @param Response The EHLO reply to parse.
   --  @param Limits The resource limits bounding the snapshot.
   --  @param Mode Strict or Compatible duplicate/conflict handling.
   --  @param Post_Tls Whether this snapshot follows a STARTTLS upgrade.
   --  @param Generation The generation number to stamp on the snapshot.
   --  @return A success carrying the snapshot, or a failure on a Strict
   --     conflict.
   function Parse
     (Response   : Smtplib.Protocol_Replies.Reply;
      Limits     : Smtplib.Limits.Resource_Limits;
      Mode       : Smtplib.Protocol_Replies.Parse_Mode :=
        Smtplib.Protocol_Replies.Strict;
      Post_Tls   : Boolean := False;
      Generation : Generation_Number := 1) return Parse_Outcome;

   --  Parse the second (post-STARTTLS) EHLO response, discarding Previous's
   --  pre-TLS capabilities and issuing a fresh generation. This is the pure
   --  data transition behind the STARTTLS orchestration: the returned snapshot
   --  shares nothing with Previous but its successor generation number, and it
   --  is marked post-TLS.
   --  @param Previous The pre-TLS snapshot being superseded.
   --  @param Response The post-STARTTLS EHLO reply.
   --  @param Limits The resource limits bounding the snapshot.
   --  @param Mode Strict or Compatible handling.
   --  @return A success carrying the new-generation snapshot, or a failure.
   function After_Starttls
     (Previous : Capability_Set;
      Response : Smtplib.Protocol_Replies.Reply;
      Limits   : Smtplib.Limits.Resource_Limits;
      Mode     : Smtplib.Protocol_Replies.Parse_Mode :=
        Smtplib.Protocol_Replies.Strict) return Parse_Outcome;

private

   subtype Entry_Index is Positive range 1 .. Max_Capabilities;
   subtype Entry_Count_Range is Natural range 0 .. Max_Capabilities;
   subtype Mech_Index is Positive range 1 .. Max_Auth_Mechanisms;
   subtype Mech_Count_Range is Natural range 0 .. Max_Auth_Mechanisms;
   subtype Cap_Raw_Index is Natural range 0 .. Max_Cap_Raw;

   type Present_Array is array (Capability_Keyword) of Boolean;

   type Cap_Entry is record
      Known   : Boolean             := False;
      Keyword : Capability_Keyword  := Cap_Size;
      First   : Positive            := 1;
      Last    : Natural             := 0;
   end record;

   type Entry_Array is array (Entry_Index) of Cap_Entry;

   package Mech_Text is new Smtplib.Text.Bounded (Max_Auth_Mech_Length);
   type Mech_Array is array (Mech_Index) of Mech_Text.Bounded_String;

   type Capability_Set is record
      The_Generation : Generation_Number  := 0;
      Post_Tls       : Boolean            := False;
      Present        : Present_Array      := [others => False];
      Entry_Total    : Entry_Count_Range  := 0;
      Entries        : Entry_Array        := [others => <>];
      Raw_Len        : Cap_Raw_Index      := 0;
      Raw            : Smtplib.Octet_Array (1 .. Max_Cap_Raw) := [others => 0];
      Size_Has_Value : Boolean            := False;
      Size_Value     : Smtplib.Octet_Count := 0;
      Mech_Total     : Mech_Count_Range   := 0;
      Mechs          : Mech_Array         := [others => <>];
   end record;

   Empty : constant Capability_Set := (others => <>);

   type Parse_Outcome (Ok : Boolean := True) is record
      Notes : Smtplib.Results.Warning_List := Smtplib.Results.No_Warnings;
      case Ok is
         when True =>
            Snap : Capability_Set;
         when False =>
            Err  : Smtplib.Errors.Error;
      end case;
   end record;

   function Is_Success (Outcome : Parse_Outcome) return Boolean is
     (Outcome.Ok);

   function Is_Failure (Outcome : Parse_Outcome) return Boolean is
     (not Outcome.Ok);

   function Snapshot (Outcome : Parse_Outcome) return Capability_Set is
     (Outcome.Snap);

   function Error (Outcome : Parse_Outcome) return Smtplib.Errors.Error is
     (Outcome.Err);

   function Warnings
     (Outcome : Parse_Outcome) return Smtplib.Results.Warning_List is
     (Outcome.Notes);

   function Generation (Set : Capability_Set) return Generation_Number is
     (Set.The_Generation);

   function Next_Generation (Set : Capability_Set) return Generation_Number is
     (Set.The_Generation + 1);

   function Is_Post_Tls (Set : Capability_Set) return Boolean is
     (Set.Post_Tls);

   function Supports
     (Set : Capability_Set; Keyword : Capability_Keyword) return Boolean is
     (Set.Present (Keyword));

   function Has_Size_Limit (Set : Capability_Set) return Boolean is
     (Set.Size_Has_Value);

   function Size_Limit (Set : Capability_Set) return Smtplib.Octet_Count is
     (Set.Size_Value);

   function Auth_Mechanism_Count (Set : Capability_Set) return Natural is
     (Set.Mech_Total);

   function Entry_Count (Set : Capability_Set) return Natural is
     (Set.Entry_Total);

   function Entry_Is_Known
     (Set : Capability_Set; Index : Positive) return Boolean is
     (Set.Entries (Index).Known);

   function Entry_Keyword
     (Set : Capability_Set; Index : Positive) return Capability_Keyword is
     (Set.Entries (Index).Keyword);

end Smtplib.Capabilities;
