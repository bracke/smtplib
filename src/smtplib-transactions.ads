--  Smtplib.Transactions -- the SMTP transaction engine: deterministic
--  transaction preparation, typed MAIL/RCPT parameters, bounded envelope
--  pipelining, per-recipient semantics, the DATA and BDAT content engines, and
--  retry-safety-critical delivery confidence (sections 29-35).
--
--  A transaction runs, over one already-open ready Session, the message-transfer
--  half of SMTP: MAIL FROM, one RCPT TO per recipient, and the content (DATA or
--  BDAT). It is split into two explicit steps.
--
--  PREPARATION (Prepare) is a pure, deterministic decision pass: against one
--  capability generation, one immutable envelope, one serialization plan, and one
--  policy, it computes every decision the run will later replay -- SMTPUTF8 need,
--  8BITMIME / BINARYMIME(+CHUNKING => BDAT), DSN parameters, REQUIRETLS, the SIZE
--  announcement, DATA vs BDAT, retry eligibility, whether PIPELINING is available,
--  and the per-recipient parameter plan. It issues NO SMTP command and opens NO
--  content source, and it is BOUND to the capability generation it was prepared
--  against: if the session's capabilities change (a new STARTTLS bumps the
--  generation) the prepared transaction is stale and Execute rejects it before
--  writing any byte.
--
--  EXECUTION (Execute) drives the prepared transaction over the session's live
--  connection, gated by the protocol state machine (invariant SMTP-001: an
--  illegal command is refused before any wire write). It produces ONE result per
--  recipient in envelope order (never a Boolean), honours the recipient policy
--  (content is sent only when the policy is satisfied and at least one recipient
--  was accepted -- invariants TXN-001, TXN-002), and tracks delivery confidence
--  keyed on the terminator boundary (invariants TXN-003, TXN-004): a failure
--  before the DATA "CRLF.CRLF" / final BDAT LAST is fully written is definitely
--  Not_Accepted (safe to retry), a failure after it but before a positive final
--  reply is Unknown (MAY have been accepted -- never Accepted, never
--  Not_Accepted), and a complete positive final reply is Accepted.
--
--  Pipelining is bounded and ledger-based (invariant SMTP-002): when PIPELINING
--  is advertised, MAIL and RCPT commands are batched (never STARTTLS/AUTH/DATA/
--  BDAT), written within the pipelining byte/count limits, and their replies are
--  mapped back to the ordered command ledger positionally and deterministically.
--  Partial reply processing preserves every earlier outcome.
--
--  Task-safety: an in-flight Execute owns the session single-task, exactly like
--  the session's own operations; the prepared transaction and every result value
--  are immutable and safely shareable.
with Smtplib.Capabilities;
with Smtplib.Envelopes;
with Smtplib.Errors;
with Smtplib.Message_Sources;
with Smtplib.Network.Clocks;
with Smtplib.Protocol_Replies;
with Smtplib.Results;
with Smtplib.Serialization;
with Smtplib.Sessions;
with Smtplib.Text;

package Smtplib.Transactions is

   package Caps renames Smtplib.Capabilities;
   package Env renames Smtplib.Envelopes;
   package Clocks renames Smtplib.Network.Clocks;
   package PR renames Smtplib.Protocol_Replies;
   package Ser renames Smtplib.Serialization;

   use type Caps.Generation_Number;

   ---------------------------------------------------------------------------
   --  Typed MAIL/RCPT parameters (section 30)
   ---------------------------------------------------------------------------

   --  The MAIL FROM BODY value the transaction announces, chosen from the plan's
   --  transport requirement and the advertised capabilities. Never a raw string.
   type Body_Encoding is
     (Body_Unspecified,  --  emit no BODY parameter (7-bit-safe, or no 8BITMIME)
      Body_7bit,         --  BODY=7BIT
      Body_8bitmime,     --  BODY=8BITMIME (requires 8BITMIME)
      Body_Binarymime);  --  BODY=BINARYMIME (requires BINARYMIME + CHUNKING)

   --  How the message content is framed on the wire (section 33 / 34).
   type Content_Framing is
     (Framing_Data,   --  the DATA dot-stuffed stream + "CRLF.CRLF" terminator
      Framing_Bdat);  --  RFC 3030 length-prefixed BDAT chunks (no dot-stuffing)

   --  Where an extension parameter is attached.
   type Parameter_Location is (On_Mail_From, On_Rcpt_To);

   --  The largest number of caller-supplied extension parameters a policy carries.
   Max_Extension_Parameters : constant := 8;

   --  Storage ceilings for an extension parameter's name and value.
   Max_Parameter_Name  : constant := 64;
   Max_Parameter_Value : constant := 256;

   --  A typed ESMTP extension parameter: a keyword, an optional value, the
   --  command it attaches to, and -- when set -- the capability that must be
   --  advertised for it to be emitted. This is the compile-time seam through
   --  which a caller contributes a parameter the library does not model natively;
   --  Prepare validates it centrally (required capability advertised, no CR / LF
   --  / NUL, bounded length). There is no raw-parameter-string entry point.
   type Extension_Parameter is private;

   --  Build an extension parameter.
   --  @param Keyword The parameter keyword (letters/digits/hyphen; no CR/LF/NUL).
   --  @param Location Whether it attaches to MAIL FROM or RCPT TO.
   --  @param Value The optional parameter value (no CR/LF/NUL/space).
   --  @param Has_Value Whether Value is present ("KEYWORD=Value" vs "KEYWORD").
   --  @param Requires The capability that must be advertised, if any.
   --  @param Has_Requirement Whether Requires gates emission.
   --  @return The typed parameter (validated at Prepare time).
   function Make_Extension_Parameter
     (Keyword         : String;
      Location        : Parameter_Location;
      Value           : String := "";
      Has_Value       : Boolean := False;
      Requires        : Caps.Capability_Keyword := Caps.Cap_Size;
      Has_Requirement : Boolean := False) return Extension_Parameter
     with Pre => Keyword'Length <= Max_Parameter_Name
                 and then Value'Length <= Max_Parameter_Value;

   --  A bounded, immutable list of extension parameters carried by a policy.
   type Extension_Parameter_List is private;

   --  The empty extension-parameter list.
   No_Extension_Parameters : constant Extension_Parameter_List;

   --  Return a copy of List with Item appended (dropped if the list is full).
   --  @param List The list so far.
   --  @param Item The parameter to append.
   --  @return The extended list.
   function Append
     (List : Extension_Parameter_List;
      Item : Extension_Parameter) return Extension_Parameter_List;

   ---------------------------------------------------------------------------
   --  Transaction policy
   ---------------------------------------------------------------------------

   --  What to do about partial recipient acceptance (section 32).
   type Recipient_Policy is
     (Send_To_Accepted,  --  DEFAULT: send content if at least one RCPT accepted
      Require_All);      --  any rejected recipient aborts before content

   --  What to do when a DSN option is requested but DSN is not advertised.
   type Dsn_Fallback is
     (Omit_Dsn_With_Warning,  --  drop the DSN parameters and warn
      Fail_On_Missing_Dsn);   --  fail preparation

   --  How the message source's line endings are treated by the DATA engine.
   type Content_Line_Endings is
     (Content_Is_Crlf,   --  the source already uses CRLF (e.g. a serialized msg)
      Normalize_Crlf);   --  convert bare CR / LF to CRLF while dot-stuffing

   --  The most payload octets one BDAT chunk carries.
   Default_Bdat_Chunk : constant := 8_192;

   --  The immutable inputs that shape a transaction's decisions and run.
   type Transaction_Policy is record
      Recipients        : Recipient_Policy := Send_To_Accepted;
      On_Missing_Dsn    : Dsn_Fallback := Fail_On_Missing_Dsn;
      Use_Chunking      : Boolean := True;
      --  Prefer BDAT when BINARYMIME/CHUNKING is available (and required).
      Announce_Size     : Boolean := True;
      --  Emit SIZE= when the server advertises SIZE and the size is known.
      Require_Tls       : Boolean := False;
      --  Emit REQUIRETLS (requires the REQUIRETLS capability).
      Line_Endings      : Content_Line_Endings := Content_Is_Crlf;
      Bdat_Chunk_Size   : Positive := Default_Bdat_Chunk;
      Extensions        : Extension_Parameter_List;
   end record;

   --  The default transaction policy.
   Default_Policy : constant Transaction_Policy;

   ---------------------------------------------------------------------------
   --  The prepared transaction (section 29)
   ---------------------------------------------------------------------------

   --  An immutable record of every deterministic decision a run will replay,
   --  bound to the capability generation it was prepared against.
   type Prepared_Transaction is private;

   --  The capability generation this transaction is bound to.
   function Generation
     (P : Prepared_Transaction) return Caps.Generation_Number;

   --  Whether the prepared transaction is still valid against a capability
   --  snapshot: valid exactly when the snapshot's generation matches the
   --  generation it was prepared against (a new STARTTLS invalidates it).
   --  @param P The prepared transaction.
   --  @param Snapshot The current capability snapshot.
   --  @return True when the generations match.
   function Is_Valid_For
     (P : Prepared_Transaction; Snapshot : Caps.Capability_Set) return Boolean;

   --  How the content will be framed (DATA or BDAT).
   function Framing (P : Prepared_Transaction) return Content_Framing;

   --  Whether the content will be sent as BDAT chunks.
   function Uses_Bdat (P : Prepared_Transaction) return Boolean;

   --  The MAIL FROM BODY encoding chosen.
   function Body_Kind (P : Prepared_Transaction) return Body_Encoding;

   --  Whether the transaction requires (and will announce) SMTPUTF8.
   function Requires_Smtputf8 (P : Prepared_Transaction) return Boolean;

   --  Whether a SIZE parameter is announced on MAIL FROM.
   function Announces_Size (P : Prepared_Transaction) return Boolean;

   --  The announced SIZE value. Only valid when Announces_Size.
   function Announced_Size (P : Prepared_Transaction) return Octet_Count
     with Pre => Announces_Size (P);

   --  Whether REQUIRETLS is announced.
   function Requires_Tls (P : Prepared_Transaction) return Boolean;

   --  Whether DSN parameters (RET/ENVID/NOTIFY/ORCPT) are emitted.
   function Uses_Dsn (P : Prepared_Transaction) return Boolean;

   --  Whether MAIL + RCPT commands will be pipelined (PIPELINING advertised).
   function Uses_Pipelining (P : Prepared_Transaction) return Boolean;

   --  Whether the message may back a retry without spooling (no single-use leaf).
   function Is_Retry_Eligible (P : Prepared_Transaction) return Boolean;

   --  How many recipients the transaction will address.
   function Recipient_Count (P : Prepared_Transaction) return Natural;

   --  The exact MAIL FROM ESMTP parameter string the run will send (for example
   --  "SIZE=4096 BODY=8BITMIME SMTPUTF8"), or the empty string. Library-generated
   --  and validated -- never a raw caller string.
   function Mail_Parameters (P : Prepared_Transaction) return String;

   --  The exact RCPT TO ESMTP parameter string for the recipient at Index of
   --  Recipients (the envelope the transaction was prepared against), for example
   --  "NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;user@example.com", or the empty
   --  string. Library-generated from the recipient's DSN options and the prepared
   --  decisions.
   --  @param P The prepared transaction.
   --  @param Recipients The envelope P was prepared against.
   --  @param Index The one-based recipient position.
   --  @return The recipient's RCPT parameter string.
   function Recipient_Parameters
     (P          : Prepared_Transaction;
      Recipients : Env.Envelope;
      Index      : Positive) return String
     with Pre => Index <= Env.Recipient_Count (Recipients);

   ---------------------------------------------------------------------------
   --  Preparation outcome
   ---------------------------------------------------------------------------

   --  The outcome of Prepare: the prepared transaction on success, or a
   --  structured error (with warnings either way).
   type Prepare_Outcome is private;

   --  Whether preparation succeeded.
   function Is_Success (Outcome : Prepare_Outcome) return Boolean;

   --  The prepared transaction. Only valid on success.
   function Value (Outcome : Prepare_Outcome) return Prepared_Transaction
     with Pre => Is_Success (Outcome);

   --  The failure error. Only valid on failure.
   function Error (Outcome : Prepare_Outcome) return Errors.Error
     with Pre => not Is_Success (Outcome);

   --  The warnings gathered during preparation (for example Dsn_Options_Omitted).
   function Warnings (Outcome : Prepare_Outcome) return Results.Warning_List;

   --  Prepare a transaction, purely and deterministically (section 29). Issues no
   --  SMTP command and opens no content source. Determines the SMTPUTF8 /
   --  8BITMIME / BINARYMIME need against the advertised capabilities, DATA vs
   --  BDAT, the DSN parameters, REQUIRETLS, the SIZE announcement (from the plan's
   --  exact or upper-bound size, rejected when it exceeds an advertised SIZE
   --  limit), retry eligibility, whether PIPELINING is available, and the
   --  per-recipient parameter plan. Fails when a required extension is not
   --  advertised (SMTPUTF8, BINARYMIME, REQUIRETLS, or a required extension
   --  parameter's capability), when a DSN option is requested but DSN is
   --  unadvertised and the policy is Fail_On_Missing_Dsn, when the message
   --  exceeds the advertised SIZE limit, or when the envelope has no recipient.
   --  @param Capabilities The session's capability snapshot (its generation binds
   --     the prepared transaction).
   --  @param Recipients The immutable transaction envelope.
   --  @param Plan The message's serialization plan (size and requirements).
   --  @param Policy The transaction policy.
   --  @return A success carrying the prepared transaction, or a failure.
   function Prepare
     (Capabilities : Caps.Capability_Set;
      Recipients   : Env.Envelope;
      Plan         : Ser.Serialization_Plan;
      Policy       : Transaction_Policy := Default_Policy) return Prepare_Outcome;

   ---------------------------------------------------------------------------
   --  Per-recipient results (section 32) -- one per recipient, never a Boolean
   ---------------------------------------------------------------------------

   --  The disposition of one recipient. Never collapsed into a Boolean
   --  (invariant TXN-003).
   type Recipient_Status is
     (Accepted,        --  a 2xx reply to this recipient's RCPT
      Temp_Rejected,   --  a 4xx reply (transient)
      Perm_Rejected,   --  a 5xx reply (permanent)
      Not_Attempted,   --  the RCPT was never issued, or issued with no reply read
      Unknown);        --  the RCPT was issued but its reply could not be obtained

   --  One recipient's outcome: its stable identifier, its disposition, and the
   --  reply code / enhanced status carried back (0 / absent when none was read).
   --  The enhanced status, when present, is the RFC 3463 class.subject.detail.
   type Recipient_Result is record
      Id            : Env.Recipient_Id;
      Status        : Recipient_Status := Not_Attempted;
      Reply_Code    : Natural := 0;
      Reply_Class   : PR.Reply_Class := PR.Nonstandard;
      Has_Enhanced  : Boolean := False;
      Enh_Class     : Natural := 0;
      Enh_Subject   : Natural := 0;
      Enh_Detail    : Natural := 0;
   end record;

   ---------------------------------------------------------------------------
   --  Delivery confidence (section 35) -- retry-safety-critical
   ---------------------------------------------------------------------------

   --  The delivery outcome, maintained independently from the per-recipient
   --  results and keyed on the terminator boundary (invariants TXN-003, TXN-004).
   --  Unknown is NEVER upgraded to Accepted or downgraded to Not_Accepted.
   type Delivery_Outcome is
     (Outcome_Accepted,                --  complete positive final reply: definite
      Outcome_Not_Accepted_Transient,  --  4xx, or a safe pre-terminator failure
      Outcome_Not_Accepted_Permanent,  --  5xx after content: definite rejection
      Outcome_Unknown);                --  after the terminator, before a positive
                                       --  final reply: acceptance is uncertain

   --  The exact content-transfer boundary the run reached (section 33): the
   --  terminator boundary is the pivot for delivery confidence.
   type Content_Boundary is
     (Boundary_Not_Started,          --  no content command issued
      Boundary_Data_Accepted,        --  DATA got its 354 intermediate
      Boundary_Source_Opened,        --  the message source was opened
      Boundary_In_Progress,          --  body octets are being written
      Boundary_Terminator_Begun,     --  the terminator / final LAST is being sent
      Boundary_Terminator_Complete,  --  the terminator / final LAST is fully sent
      Boundary_Final_Reply_Complete);  --  the final reply has been read

   ---------------------------------------------------------------------------
   --  The transaction result
   ---------------------------------------------------------------------------

   --  The immutable outcome of Execute: the per-recipient results in envelope
   --  order, the delivery confidence and its boundary, whether content was sent,
   --  whether the session should be reconnected before reuse, a structured error
   --  on a hard failure, and any warnings.
   type Transaction_Result is private;

   --  Whether the transaction ran without a hard (protocol/transport) error. A
   --  recipient rejection or a non-Accepted delivery is NOT a hard failure: it is
   --  reported through the per-recipient results and the confidence.
   function Is_Success (R : Transaction_Result) return Boolean;

   --  The delivery confidence (section 35).
   function Confidence (R : Transaction_Result) return Delivery_Outcome;

   --  The exact content boundary the run reached.
   function Boundary (R : Transaction_Result) return Content_Boundary;

   --  Whether message content was sent (DATA/BDAT was issued). Never true when no
   --  recipient was accepted (invariant TXN-002).
   function Content_Sent (R : Transaction_Result) return Boolean;

   --  How many recipient results the transaction produced (the envelope's
   --  recipient count).
   function Recipient_Result_Count (R : Transaction_Result) return Natural;

   --  The result for the recipient at a one-based envelope position.
   function Recipient_Outcome
     (R : Transaction_Result; Index : Positive) return Recipient_Result
     with Pre => Index <= Recipient_Result_Count (R);

   --  How many recipients were accepted.
   function Accepted_Count (R : Transaction_Result) return Natural;

   --  Whether the session must be reconnected before reuse: true whenever the
   --  delivery is Unknown or the connection desynchronized (invariant TXN-004 --
   --  an Unknown acceptance must not be silently retried on the same session).
   function Advises_Reconnect (R : Transaction_Result) return Boolean;

   --  The structured error on a hard failure. Only valid when not Is_Success.
   function Error (R : Transaction_Result) return Errors.Error
     with Pre => not Is_Success (R);

   --  The warnings gathered during the run.
   function Warnings (R : Transaction_Result) return Results.Warning_List;

   ---------------------------------------------------------------------------
   --  Execution (sections 30-35)
   ---------------------------------------------------------------------------

   --  Execute a prepared transaction over an open, ready session, streaming the
   --  message from Source. Rejects a stale prepared transaction (its generation
   --  no longer matches the session's capabilities) BEFORE any wire write. Sends
   --  MAIL FROM and one RCPT TO per recipient (pipelined within the pipelining
   --  limits when advertised, else command-by-command), maps every reply to the
   --  ordered command ledger positionally (invariant SMTP-002), and produces one
   --  result per recipient in envelope order (invariant TXN-003). Content is sent
   --  only when the recipient policy is satisfied and at least one recipient was
   --  accepted (invariants TXN-001, TXN-002); otherwise it issues RSET when the
   --  session is synchronized and classifies the delivery Not_Accepted. The DATA
   --  path requires the 354 intermediate before opening Source and streams it
   --  through the dot-stuffing transformer to the "CRLF.CRLF" terminator; the
   --  BDAT path frames length-prefixed chunks ending in "BDAT n LAST". Delivery
   --  confidence is tracked on the terminator boundary (invariant TXN-004): a
   --  failure before the terminator is Not_Accepted, after it Unknown, and a
   --  positive final reply Accepted. On an Unknown or desynchronized outcome the
   --  session is closed; on a clean outcome it is left ready for reuse.
   --  @param Session The open, ready session (advanced in place).
   --  @param Prepared The prepared transaction (bound to a capability generation).
   --  @param Recipients The envelope the transaction was prepared against.
   --  @param Source The message content source (the serialized RFC 5322 message).
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Result The immutable transaction outcome.
   procedure Execute
     (Session   : in out Sessions.Session;
      Prepared  : Prepared_Transaction;
      Recipients : Env.Envelope;
      Source    : in out Message_Sources.Content_Source'Class;
      Context   : Clocks.Operation_Context;
      Result    : out Transaction_Result);

private

   ---------------------------------------------------------------------------
   --  Extension parameters
   ---------------------------------------------------------------------------

   package Param_Name_Text  is new Smtplib.Text.Bounded (Max_Parameter_Name);
   package Param_Value_Text is new Smtplib.Text.Bounded (Max_Parameter_Value);

   type Extension_Parameter is record
      Keyword         : Param_Name_Text.Bounded_String := Param_Name_Text.Empty;
      Value           : Param_Value_Text.Bounded_String := Param_Value_Text.Empty;
      Has_Value       : Boolean := False;
      Location        : Parameter_Location := On_Mail_From;
      Requires        : Caps.Capability_Keyword := Caps.Cap_Size;
      Has_Requirement : Boolean := False;
   end record;

   subtype Ext_Count is Natural range 0 .. Max_Extension_Parameters;
   subtype Ext_Index is Positive range 1 .. Max_Extension_Parameters;

   type Ext_Array is array (Ext_Index) of Extension_Parameter;

   type Extension_Parameter_List is record
      Count : Ext_Count := 0;
      Items : Ext_Array := [others => <>];
   end record;

   No_Extension_Parameters : constant Extension_Parameter_List :=
     (Count => 0, Items => [others => <>]);

   Default_Policy : constant Transaction_Policy :=
     (Recipients      => Send_To_Accepted,
      On_Missing_Dsn  => Fail_On_Missing_Dsn,
      Use_Chunking    => True,
      Announce_Size   => True,
      Require_Tls      => False,
      Line_Endings    => Content_Is_Crlf,
      Bdat_Chunk_Size  => Default_Bdat_Chunk,
      Extensions      => No_Extension_Parameters);

   ---------------------------------------------------------------------------
   --  Prepared transaction
   ---------------------------------------------------------------------------

   --  The rendered MAIL FROM parameter string ("SIZE=.. BODY=.. SMTPUTF8 ..").
   package Mail_Param_Text is new Smtplib.Text.Bounded (512);

   type Prepared_Transaction is record
      Gen           : Caps.Generation_Number := 0;
      The_Framing   : Content_Framing := Framing_Data;
      Body_Enc      : Body_Encoding := Body_Unspecified;
      Utf8          : Boolean := False;
      Size_Set      : Boolean := False;
      Size_Value    : Octet_Count := 0;
      Tls_Required  : Boolean := False;
      Dsn           : Boolean := False;
      Pipelining    : Boolean := False;
      Retry_Ok      : Boolean := False;
      Rcpt_Total    : Natural := 0;
      Recip_Policy  : Recipient_Policy := Send_To_Accepted;
      Line_Endings  : Content_Line_Endings := Content_Is_Crlf;
      Chunk_Size    : Positive := Default_Bdat_Chunk;
      Mail_Params   : Mail_Param_Text.Bounded_String := Mail_Param_Text.Empty;
      Rcpt_Ext      : Extension_Parameter_List := No_Extension_Parameters;
   end record;

   function Generation
     (P : Prepared_Transaction) return Caps.Generation_Number is (P.Gen);

   function Is_Valid_For
     (P : Prepared_Transaction; Snapshot : Caps.Capability_Set) return Boolean is
     (Caps.Generation (Snapshot) = P.Gen);

   function Framing (P : Prepared_Transaction) return Content_Framing is
     (P.The_Framing);

   function Uses_Bdat (P : Prepared_Transaction) return Boolean is
     (P.The_Framing = Framing_Bdat);

   function Body_Kind (P : Prepared_Transaction) return Body_Encoding is
     (P.Body_Enc);

   function Requires_Smtputf8 (P : Prepared_Transaction) return Boolean is
     (P.Utf8);

   function Announces_Size (P : Prepared_Transaction) return Boolean is
     (P.Size_Set);

   function Announced_Size (P : Prepared_Transaction) return Octet_Count is
     (P.Size_Value);

   function Requires_Tls (P : Prepared_Transaction) return Boolean is
     (P.Tls_Required);

   function Uses_Dsn (P : Prepared_Transaction) return Boolean is (P.Dsn);

   function Uses_Pipelining (P : Prepared_Transaction) return Boolean is
     (P.Pipelining);

   function Is_Retry_Eligible (P : Prepared_Transaction) return Boolean is
     (P.Retry_Ok);

   function Recipient_Count (P : Prepared_Transaction) return Natural is
     (P.Rcpt_Total);

   function Mail_Parameters (P : Prepared_Transaction) return String is
     (Mail_Param_Text.To_String (P.Mail_Params));

   ---------------------------------------------------------------------------
   --  Preparation outcome
   ---------------------------------------------------------------------------

   type Prepare_Outcome (Ok : Boolean := False) is record
      Notes : Results.Warning_List := Results.No_Warnings;
      case Ok is
         when True  => The_Value : Prepared_Transaction;
         when False => The_Error : Errors.Error;
      end case;
   end record;

   function Is_Success (Outcome : Prepare_Outcome) return Boolean is
     (Outcome.Ok);

   function Value (Outcome : Prepare_Outcome) return Prepared_Transaction is
     (Outcome.The_Value);

   function Error (Outcome : Prepare_Outcome) return Errors.Error is
     (Outcome.The_Error);

   function Warnings (Outcome : Prepare_Outcome) return Results.Warning_List is
     (Outcome.Notes);

   ---------------------------------------------------------------------------
   --  Transaction result
   ---------------------------------------------------------------------------

   subtype Result_Index is Positive range 1 .. Env.Max_Recipients;
   type Result_Array is array (Result_Index) of Recipient_Result;

   type Transaction_Result is record
      Ok           : Boolean := False;
      Conf         : Delivery_Outcome := Outcome_Not_Accepted_Transient;
      Bound        : Content_Boundary := Boundary_Not_Started;
      Sent         : Boolean := False;
      Reconnect    : Boolean := False;
      Rcpt_Total   : Natural := 0;
      Accepted     : Natural := 0;
      Rcpts        : Result_Array := [others => <>];
      Err          : Errors.Error :=
        Errors.Make (Errors.Internal_Error, Errors.Internal_Domain,
                     Errors.Preparation_Phase, "smtplib.transaction.uninitialized");
      Notes        : Results.Warning_List := Results.No_Warnings;
   end record;

   function Is_Success (R : Transaction_Result) return Boolean is (R.Ok);
   function Confidence (R : Transaction_Result) return Delivery_Outcome is
     (R.Conf);
   function Boundary (R : Transaction_Result) return Content_Boundary is
     (R.Bound);
   function Content_Sent (R : Transaction_Result) return Boolean is (R.Sent);
   function Recipient_Result_Count (R : Transaction_Result) return Natural is
     (R.Rcpt_Total);
   function Recipient_Outcome
     (R : Transaction_Result; Index : Positive) return Recipient_Result is
     (R.Rcpts (Index));
   function Accepted_Count (R : Transaction_Result) return Natural is
     (R.Accepted);
   function Advises_Reconnect (R : Transaction_Result) return Boolean is
     (R.Reconnect);
   function Error (R : Transaction_Result) return Errors.Error is (R.Err);
   function Warnings (R : Transaction_Result) return Results.Warning_List is
     (R.Notes);

end Smtplib.Transactions;
