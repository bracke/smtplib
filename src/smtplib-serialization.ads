--  Smtplib.Serialization -- deterministic serialization planning and the
--  streaming RFC 5322 / MIME serializer (sections 23 and 24).
--
--  This layer turns a finalized message into on-wire octets in two explicit
--  steps. PLANNING (Plan) computes -- deterministically and BEFORE any SMTP MAIL
--  FROM -- every decision serialization will later replay: the per-header
--  encoding and folding, the per-parameter RFC 2231 policy, the per-entity
--  transfer encoding, the overall body transport requirement, the SMTPUTF8
--  requirement, the source-repeatability summary, the serialized size (exact,
--  upper-bound, or unknown), accumulated warnings, transformation restrictions,
--  per-entity path diagnostics, and a stable plan fingerprint. Planning reads
--  NOTHING ambient -- no clock, pid, task id, filesystem order, hash order, or
--  random -- and it never opens a content source, so the same message + profile
--  + limits always yield the same plan (invariant SER-001, plan half).
--
--  SERIALIZING (Serialize) streams the message to a composable octet sink,
--  replaying the plan: it emits the folded headers, the MIME structure (frozen
--  boundaries in node order, preamble/epilogue), and each leaf's transfer-encoded
--  content read on the fly from its content source. It maintains canonical CRLF
--  in the body it PRODUCES, counts the octets it emits and verifies the count
--  against the plan's exact size (invariant SER-002), honours cancellation and
--  deadlines, closes every content source it opens even on early failure, and
--  never mutates the plan. Serializing the same message + plan twice yields
--  byte-identical output (invariant SER-001).
--
--  CRITICAL layering (invariant SER-003): the serializer produces the RAW RFC
--  5322 message and applies NO SMTP dot-transparency and NO CRLF "." CRLF
--  terminator -- those belong to the transport and are added only by the DATA /
--  BDAT adapter sinks in Smtplib.Serialization.Sinks. The bare serializer output
--  is the message itself.
--
--  Layering: this package plans and reports requirements. It never consults a
--  live SMTP session, a transaction, the network, TLS, or negotiated
--  capabilities, and it depends on none of them.
with Smtplib.Errors;
with Smtplib.Limits;
with Smtplib.Message_Sources;
with Smtplib.Messages;
with Smtplib.Mime;
with Smtplib.Network.Clocks;
with Smtplib.Protocol;
with Smtplib.Results;
with Smtplib.Text;

package Smtplib.Serialization is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Serialization profiles
   ---------------------------------------------------------------------------

   --  How a message is rendered to the wire. Immutable, chosen per serialization.
   type Serialization_Profile is
     (Strict_Traditional,
      --  ASCII-only headers; non-ASCII display names and subjects become RFC
      --  2047 encoded words. The most conservative, widest-compatibility form.
      Modern_Compatible,
      --  DEFAULT. Non-ASCII display names and subjects become encoded words; the
      --  transport stays ASCII. Interoperable with legacy receivers.
      Native_Utf8,
      --  RFC 6532 UTF-8 headers: non-ASCII header text is emitted verbatim.
      --  Requires SMTPUTF8 on the transport.
      Preserve_Preencoded);
      --  Trust caller-provided encoding; minimal transformation -- header text is
      --  emitted verbatim without adding encoded words.

   --  The default profile.
   Default_Profile : constant Serialization_Profile := Modern_Compatible;

   ---------------------------------------------------------------------------
   --  Plan fingerprint
   ---------------------------------------------------------------------------

   --  A stable 64-bit hash over a plan's decisions. Same message + profile +
   --  providers yield the same fingerprint; a change to any decision changes it.
   type Plan_Fingerprint is mod 2 ** 64;

   ---------------------------------------------------------------------------
   --  The serialization plan
   ---------------------------------------------------------------------------

   --  An immutable record of every serialization decision, computed by Plan.
   type Serialization_Plan is private;

   --  The profile the plan was computed for.
   --  @param Plan The serialization plan.
   --  @return The serialization profile.
   function Profile (Plan : Serialization_Plan) return Serialization_Profile;

   --  The serialized size, as an exact value, an upper bound, or unknown. It is
   --  the canonical message size BEFORE any SMTP dot-transparency, BDAT framing,
   --  or terminator: headers, the header/body separator, MIME boundaries,
   --  transfer encodings, canonical CRLF, preamble, and epilogue are included;
   --  SMTP commands, dot-stuffing, the DATA terminator, and BDAT framing are not.
   --  @param Plan The serialization plan.
   --  @return The serialized size estimate.
   function Serialized_Size (Plan : Serialization_Plan) return Size_Estimate;

   --  Whether the serialized size is known exactly.
   --  @param Plan The serialization plan.
   --  @return True when Serialized_Size is Exact.
   function Is_Exact_Size (Plan : Serialization_Plan) return Boolean;

   --  The exact serialized size in octets. Only valid when Is_Exact_Size.
   --  @param Plan The serialization plan.
   --  @return The exact octet count Serialize will produce.
   function Exact_Size (Plan : Serialization_Plan) return Octet_Count
     with Pre => Is_Exact_Size (Plan);

   --  The body transport class the message requires (7bit / 8bit / binary): the
   --  maximum over every entity's content-transfer-encoding.
   --  @param Plan The serialization plan.
   --  @return The required transport class.
   function Transport_Requirement
     (Plan : Serialization_Plan) return Smtplib.Mime.Transport_Class;

   --  Whether the message requires the 8BITMIME extension.
   function Requires_8bitmime (Plan : Serialization_Plan) return Boolean;

   --  Whether the message requires BINARYMIME (and thus CHUNKING and BDAT).
   function Requires_Binarymime (Plan : Serialization_Plan) return Boolean;

   --  Whether the message requires SMTPUTF8: a non-ASCII addr-spec anywhere in
   --  the header addresses, a non-ASCII MIME parameter value, or -- under the
   --  Native_Utf8 profile -- any non-ASCII header text emitted verbatim.
   --  @param Plan The serialization plan.
   --  @return True when SMTPUTF8 is required.
   function Requires_Smtputf8 (Plan : Serialization_Plan) return Boolean;

   --  The weakest repeatability across every leaf content source: Single_Use if
   --  any leaf is single-use (the message cannot be re-serialized without
   --  spooling), else Reopenable or Random_Access.
   --  @param Plan The serialization plan.
   --  @return The source-repeatability summary.
   function Source_Repeatability_Summary
     (Plan : Serialization_Plan) return Source_Repeatability;

   --  Whether the message can be re-serialized without spooling (no leaf is
   --  single-use).
   function Is_Repeatable (Plan : Serialization_Plan) return Boolean;

   --  Whether the message is transformation-restricted: an opaque (unsafe)
   --  header field is present, so later phases must not transform what they
   --  cannot prove safe.
   --  @param Plan The serialization plan.
   --  @return True when a transformation restriction is in effect.
   function Is_Transformation_Restricted
     (Plan : Serialization_Plan) return Boolean;

   --  The warnings accumulated while planning (for example
   --  Exact_Size_Unavailable when a content-dependent encoding or an unknown
   --  source size prevents an exact size).
   --  @param Plan The serialization plan.
   --  @return The plan's warning list.
   function Warnings
     (Plan : Serialization_Plan) return Smtplib.Results.Warning_List;

   --  The deterministic plan fingerprint.
   --  @param Plan The serialization plan.
   --  @return The 64-bit fingerprint.
   function Fingerprint (Plan : Serialization_Plan) return Plan_Fingerprint;

   --  The plan fingerprint as 16 lower-case hexadecimal digits.
   --  @param Plan The serialization plan.
   --  @return The fingerprint image.
   function Fingerprint_Image (Plan : Serialization_Plan) return String
     with Post => Fingerprint_Image'Result'Length = 16;

   ---------------------------------------------------------------------------
   --  Per-header decisions
   ---------------------------------------------------------------------------

   --  How many header fields the plan will emit (message-level fields plus every
   --  entity's Content-* fields).
   function Header_Decision_Count (Plan : Serialization_Plan) return Natural;

   --  The canonical name of the header at a one-based index (in emission order).
   function Header_Name
     (Plan : Serialization_Plan; Index : Positive) return String
     with Pre => Index <= Header_Decision_Count (Plan);

   --  Whether the header at Index uses RFC 2047 encoded words.
   function Header_Uses_Encoded_Words
     (Plan : Serialization_Plan; Index : Positive) return Boolean
     with Pre => Index <= Header_Decision_Count (Plan);

   --  The exact serialized octet length of the header at Index, its terminating
   --  CRLF included.
   function Header_Byte_Length
     (Plan : Serialization_Plan; Index : Positive) return Octet_Count
     with Pre => Index <= Header_Decision_Count (Plan);

   ---------------------------------------------------------------------------
   --  Per-entity diagnostics
   ---------------------------------------------------------------------------

   --  How many MIME entities the tree holds (one per node).
   function Entity_Count (Plan : Serialization_Plan) return Natural;

   --  The tree node index of the entity at a one-based position (node order).
   function Entity_Node
     (Plan : Serialization_Plan; Index : Positive) return Smtplib.Mime.Node_Reference
     with Pre => Index <= Entity_Count (Plan);

   --  The path diagnostic of the entity at Index (a slash-separated child path
   --  from the root, for example "/" for the root or "/2/1").
   function Entity_Path
     (Plan : Serialization_Plan; Index : Positive) return String
     with Pre => Index <= Entity_Count (Plan);

   --  Whether the entity at Index is a content leaf (discrete or encapsulated),
   --  so it carries a transfer encoding and a body size.
   function Entity_Is_Leaf
     (Plan : Serialization_Plan; Index : Positive) return Boolean
     with Pre => Index <= Entity_Count (Plan);

   --  The transfer encoding of the leaf entity at Index.
   function Entity_Encoding
     (Plan : Serialization_Plan; Index : Positive)
      return Smtplib.Mime.Content_Transfer_Encoding
     with Pre => Index <= Entity_Count (Plan)
                 and then Entity_Is_Leaf (Plan, Index);

   --  The serialized body-size estimate of the leaf entity at Index (transfer
   --  encoding applied). Indeterminate for a multipart node.
   function Entity_Size
     (Plan : Serialization_Plan; Index : Positive) return Size_Estimate
     with Pre => Index <= Entity_Count (Plan);

   ---------------------------------------------------------------------------
   --  Planning
   ---------------------------------------------------------------------------

   --  The outcome of Plan: the plan on success, or a structured error.
   type Plan_Outcome is private;

   --  Whether planning succeeded.
   function Is_Success (Outcome : Plan_Outcome) return Boolean;

   --  The computed plan. Only valid on success.
   function Value (Outcome : Plan_Outcome) return Serialization_Plan
     with Pre => Is_Success (Outcome);

   --  The failure error. Only valid on failure.
   function Error (Outcome : Plan_Outcome) return Smtplib.Errors.Error
     with Pre => not Is_Success (Outcome);

   --  Compute the serialization plan for a finalized message under a profile.
   --  Deterministic and side-effect-free: it reads only the message, the
   --  profile, and the limits, and never opens a content source (so it can run
   --  before MAIL FROM). Fails when a header cannot be folded legally
   --  (smtplib.serialization.unfoldable-header) or the message exceeds a
   --  configured serialized-size bound (smtplib.serialization.message-too-large).
   --  @param Message The finalized message (read by reference).
   --  @param Profile The serialization profile.
   --  @param Limits The resource limits (bounds the serialized size).
   --  @return The plan outcome.
   function Plan
     (Message : Smtplib.Messages.Finalized_Message;
      Profile : Serialization_Profile := Default_Profile;
      Limits  : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults) return Plan_Outcome
     with Pre => Smtplib.Messages.Is_Finalized (Message);

   ---------------------------------------------------------------------------
   --  Streaming serialization
   ---------------------------------------------------------------------------

   --  The ambient inputs of a serialization run: the clock, deadline, and
   --  cancellation token honoured while streaming content.
   subtype Serialization_Context is Smtplib.Message_Sources.Operation_Context;

   --  A context with no clock, deadline, or cancellation in effect.
   --  @return An empty serialization context.
   function Default_Context return Serialization_Context;

   --  The outcome of Serialize.
   type Serialize_Outcome is private;

   --  Whether serialization succeeded.
   function Is_Success (Outcome : Serialize_Outcome) return Boolean;

   --  The failure error. Only valid on failure.
   function Error (Outcome : Serialize_Outcome) return Smtplib.Errors.Error
     with Pre => not Is_Success (Outcome);

   --  The number of message octets emitted to the sink (on success this equals
   --  the plan's exact size when the plan was exact).
   --  @param Outcome The serialize outcome.
   --  @return The produced octet count.
   function Bytes_Written (Outcome : Serialize_Outcome) return Octet_Count;

   --  The path diagnostic of the entity being serialized when a failure or
   --  cancellation occurred (empty on success or a header-phase failure).
   --  @param Outcome The serialize outcome.
   --  @return The failing entity path.
   function Failing_Entity_Path (Outcome : Serialize_Outcome) return String;

   --  Serialize a finalized message to Sink, replaying Plan. Emits the folded
   --  headers, the MIME structure with the frozen boundaries in node order, and
   --  each leaf's transfer-encoded content streamed from its source. Maintains
   --  canonical CRLF in the produced body, counts the emitted octets and, when
   --  the plan is exact, verifies the total equals the plan's exact size
   --  (invariant SER-002; a mismatch fails with
   --  smtplib.serialization.size-mismatch). Honours the context's cancellation
   --  and deadline, closes every content source it opens (even on early failure),
   --  reports the failing entity path, and never mutates the plan. Applies NO
   --  SMTP framing (invariant SER-003).
   --  @param Message The finalized message (read by reference).
   --  @param Plan The plan computed for this message + profile.
   --  @param Sink The ordered octet destination.
   --  @param Context The ambient clock / deadline / cancellation.
   --  @param Outcome The serialize outcome.
   procedure Serialize
     (Message : Smtplib.Messages.Finalized_Message;
      Plan    : Serialization_Plan;
      Sink    : in out Smtplib.Protocol.Octet_Sink'Class;
      Context : Serialization_Context := Default_Context;
      Outcome : out Serialize_Outcome)
     with Pre => Smtplib.Messages.Is_Finalized (Message);

private

   ---------------------------------------------------------------------------
   --  Bounded storage
   ---------------------------------------------------------------------------

   Max_Plan_Headers  : constant := 300;
   Max_Plan_Entities : constant := 64;   --  >= the MIME layer's node capacity
   Max_Header_Name   : constant := 128;
   Max_Path_Length   : constant := 128;

   package Name_Store is new Smtplib.Text.Bounded (Max_Header_Name);
   package Path_Store is new Smtplib.Text.Bounded (Max_Path_Length);

   type Header_Decision is record
      Name    : Name_Store.Bounded_String := Name_Store.Empty;
      Encoded : Boolean := False;
      Length  : Octet_Count := 0;
   end record;

   type Header_Decision_Array is
     array (1 .. Max_Plan_Headers) of Header_Decision;

   type Entity_Decision is record
      Node     : Smtplib.Mime.Node_Reference := 0;
      Path     : Path_Store.Bounded_String := Path_Store.Empty;
      Is_Leaf  : Boolean := False;
      Encoding : Smtplib.Mime.Content_Transfer_Encoding :=
        Smtplib.Mime.CTE_7bit;
      Size     : Size_Estimate := (Determinacy => Indeterminate);
   end record;

   type Entity_Decision_Array is
     array (1 .. Max_Plan_Entities) of Entity_Decision;

   type Serialization_Plan is record
      Present     : Boolean := False;
      Profile     : Serialization_Profile := Default_Profile;
      Size        : Size_Estimate := (Determinacy => Indeterminate);
      Transport   : Smtplib.Mime.Transport_Class := Smtplib.Mime.Seven_Bit;
      Needs_Utf8  : Boolean := False;
      Repeat      : Source_Repeatability := Random_Access;
      Restricted  : Boolean := False;
      Print       : Plan_Fingerprint := 0;
      Notes       : Smtplib.Results.Warning_List := Smtplib.Results.No_Warnings;
      H_Count     : Natural := 0;
      Headers     : Header_Decision_Array := [others => <>];
      E_Count     : Natural := 0;
      Entities    : Entity_Decision_Array := [others => <>];
   end record;

   type Plan_Outcome (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Serialization_Plan;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   type Serialize_Outcome is record
      Ok        : Boolean := False;
      The_Error : Smtplib.Errors.Error;
      Written   : Octet_Count := 0;
      Fail_Path : Path_Store.Bounded_String := Path_Store.Empty;
   end record;

   function Default_Context return Serialization_Context is
     (Smtplib.Network.Clocks.Make_Context);

end Smtplib.Serialization;
