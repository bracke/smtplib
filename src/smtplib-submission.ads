--  Smtplib.Submission -- the top-level send API, the submission result, and the
--  safety-critical retry driver (section 38).
--
--  This is the one place the whole stack comes together: a Client_Configuration,
--  an envelope, and a message become a delivery attempt (or a bounded series of
--  attempts) against an SMTP server. There is deliberately no monolithic
--  Send_Email: submission composes the session engine (open), the transaction
--  engine (prepare + execute), and -- for the one-shot forms -- the retry driver,
--  each already built and tested in its own layer.
--
--  Five entry shapes are provided: submit one transaction on a caller-opened
--  session; a one-shot synchronous submit that opens, runs, and classifies reuse
--  per the configuration; a typed-message submit that derives the envelope,
--  plans, serializes (or seals, when spooling is configured), and sends; a
--  raw-serialized-source submit with an explicit envelope; and a
--  message-with-explicit-envelope convenience.
--
--  Every substantial result is a Submission_Result, never a bare Boolean: it
--  carries the overall outcome, the delivery confidence (Phase 16), the envelope
--  used, the per-recipient results, the delivery boundary reached, the complete
--  attempt history (one entry per attempt), the accumulated warnings, the
--  structured error on failure, the resulting session reusability, and the unsafe
--  choices that were in effect.
--
--  RETRY SAFETY (SAFETY-CRITICAL, invariants SUBMIT-001..004). The retry driver
--  automatically retries ONLY a definite transient non-acceptance, only when the
--  source is repeatable or sealed, only when the message identity is stable, only
--  when no recipient was already accepted this attempt (no duplicate risk), only
--  within the attempt limit, and only when not cancelled. It NEVER automatically
--  retries after an unknown acceptance (the message may have been delivered), a
--  partial success, a permanent rejection, or an invalid local preparation. The
--  single, explicit, traceable override is a duplicate-risk acknowledgement in
--  the retry policy, and even then only for the unknown-acceptance case. The
--  decision is exposed as Classify_Retry so it can be reviewed and tested in
--  isolation. The backoff is a bounded schedule the caller may consult to pace
--  attempts; this driver is NOT a durable long-term scheduler (non-goal,
--  section 3) and never persists or sleeps.
with Smtplib.Configuration;
with Smtplib.Envelopes;
with Smtplib.Errors;
with Smtplib.Messages;
with Smtplib.Message_Sources;
with Smtplib.Network.Clocks;
with Smtplib.Results;
with Smtplib.Serialization;
with Smtplib.Sessions;
with Smtplib.Transactions;
with Smtplib.Unsafe;

package Smtplib.Submission is

   package Cfg renames Smtplib.Configuration;
   package Env renames Smtplib.Envelopes;
   package Msg renames Smtplib.Messages;
   package Src renames Smtplib.Message_Sources;
   package Clocks renames Smtplib.Network.Clocks;
   package Ser renames Smtplib.Serialization;
   package Txn renames Smtplib.Transactions;

   ---------------------------------------------------------------------------
   --  Retry eligibility (section 38) -- SAFETY-CRITICAL
   ---------------------------------------------------------------------------

   --  Why the retry driver stopped, or that another attempt is eligible. Exposed
   --  so the eligibility decision is reviewable and testable in isolation.
   type Retry_Decision is
     (Retry_Eligible,          --  a definite transient non-acceptance may retry
      Stop_Delivered,          --  the server took responsibility; never retry
      Stop_Permanent,          --  a definite 5xx rejection; never retry
      Stop_Unknown,            --  acceptance uncertain; never retry by default
      Stop_Partial,            --  a recipient was already accepted; no wholesale
      Stop_Nonrepeatable,      --  a single-use source cannot back a retry
      Stop_Unstable_Identity,  --  message identity is not stable across attempts
      Stop_Attempt_Limit,      --  the attempt limit is reached
      Stop_Cancelled,          --  cancellation was requested
      Stop_Not_Enabled,        --  automatic retry is disabled by policy
      Stop_Local_Error);       --  an invalid local preparation; never retry

   --  The inputs the retry decision is a pure function of.
   type Retry_Inputs is record
      Confidence            : Txn.Delivery_Outcome := Txn.Outcome_Unknown;
      Accepted_This_Attempt : Natural := 0;
      Source_Repeatable     : Boolean := False;
      Identity_Stable       : Boolean := False;
      Attempt_Number        : Smtplib.Attempt_Count := 1;
      Max_Attempts          : Smtplib.Attempt_Count := 1;
      Cancelled             : Boolean := False;
      Enabled               : Boolean := True;
      Local_Error           : Boolean := False;
      Duplicate_Risk_Ack    : Boolean := False;
   end record;

   --  The retry-eligibility decision, as a pure function (invariants
   --  SUBMIT-001, SUBMIT-002, SUBMIT-003). See the body for the full rationale.
   --  @param Inputs The classified state after an attempt.
   --  @return Whether another attempt is eligible, or why it is refused.
   function Classify_Retry (Inputs : Retry_Inputs) return Retry_Decision;

   ---------------------------------------------------------------------------
   --  Attempt history (section 38)
   ---------------------------------------------------------------------------

   --  How far one attempt reached.
   type Attempt_Phase is
     (Reached_Preparation,  --  prepared (or failed to prepare) the transaction
      Reached_Connection,   --  opened (or failed to open) the session
      Reached_Transaction,  --  ran the transaction
      Reached_Final);       --  the attempt completed

   --  The most attempts the history records (bounded, invariant CORE-003).
   Max_Recorded_Attempts : constant := 16;

   ---------------------------------------------------------------------------
   --  Overall outcome
   ---------------------------------------------------------------------------

   --  The overall submission outcome.
   type Submission_Outcome is
     (Sub_Accepted,               --  the server accepted responsibility (all)
      Sub_Partial,                --  accepted for some recipients, rejected others
      Sub_Not_Accepted_Transient, --  a definite transient non-acceptance (4xx)
      Sub_Not_Accepted_Permanent, --  a definite permanent rejection (5xx)
      Sub_Unknown,                --  acceptance could not be determined
      Sub_Preparation_Failed,     --  invalid local input / plan / envelope
      Sub_Connection_Failed,      --  no session could be opened
      Sub_Cancelled);             --  cancellation was requested

   ---------------------------------------------------------------------------
   --  Submission result
   ---------------------------------------------------------------------------

   --  The immutable result of a submission. Never a bare Boolean.
   type Submission_Result is private;

   --  Whether the server took responsibility for at least one recipient (the
   --  outcome is Sub_Accepted or Sub_Partial). Even then, inspect the
   --  per-recipient results and the delivery confidence.
   function Is_Success (Result : Submission_Result) return Boolean;

   --  The overall outcome.
   function Outcome (Result : Submission_Result) return Submission_Outcome;

   --  The delivery confidence (Phase 16), maintained independently from the
   --  outcome and never collapsed into it.
   function Confidence (Result : Submission_Result) return Delivery_Confidence;

   --  The envelope the submission used (derived or supplied).
   function Envelope (Result : Submission_Result) return Env.Envelope;

   --  Whether a transaction actually ran (false for an open or preparation
   --  failure before any transaction).
   function Has_Transaction (Result : Submission_Result) return Boolean;

   --  The final transaction result, carrying the per-recipient results, the
   --  content boundary reached, and the delivery outcome. Only valid when
   --  Has_Transaction (Result).
   function Transaction (Result : Submission_Result) return Txn.Transaction_Result
     with Pre => Has_Transaction (Result);

   --  How many recipient results the submission produced (zero when no
   --  transaction ran).
   function Recipient_Result_Count (Result : Submission_Result) return Natural;

   --  The result for the recipient at a one-based envelope position. Only valid
   --  when a transaction ran.
   function Recipient_Outcome
     (Result : Submission_Result; Index : Positive) return Txn.Recipient_Result
     with Pre => Index <= Recipient_Result_Count (Result);

   --  The content boundary the final attempt reached (Phase 16). The submission
   --  layer's proxy for "the final reply": the pivot for delivery confidence.
   function Boundary (Result : Submission_Result) return Txn.Content_Boundary;

   --  The number of attempts recorded.
   function Attempt_Count (Result : Submission_Result) return Natural;

   --  The one-based number of the attempt at Index.
   function Attempt_Number
     (Result : Submission_Result; Index : Positive) return Smtplib.Attempt_Count
     with Pre => Index <= Attempt_Count (Result);

   --  How far the attempt at Index reached.
   function Attempt_Phase_Reached
     (Result : Submission_Result; Index : Positive) return Attempt_Phase
     with Pre => Index <= Attempt_Count (Result);

   --  The outcome of the attempt at Index.
   function Attempt_Outcome
     (Result : Submission_Result; Index : Positive) return Submission_Outcome
     with Pre => Index <= Attempt_Count (Result);

   --  The delivery confidence of the attempt at Index.
   function Attempt_Confidence
     (Result : Submission_Result; Index : Positive) return Delivery_Confidence
     with Pre => Index <= Attempt_Count (Result);

   --  How many warnings the attempt at Index gathered.
   function Attempt_Warning_Count
     (Result : Submission_Result; Index : Positive) return Natural
     with Pre => Index <= Attempt_Count (Result);

   --  The retry decision the driver made after the attempt at Index.
   function Attempt_Decision
     (Result : Submission_Result; Index : Positive) return Retry_Decision
     with Pre => Index <= Attempt_Count (Result);

   --  The accumulated warnings across the whole submission.
   function Warnings (Result : Submission_Result) return Results.Warning_List;

   --  The structured error on a hard failure. Only valid when the submission did
   --  not accept and carries a structured error (not a plain per-recipient
   --  rejection).
   function Error (Result : Submission_Result) return Errors.Error;

   --  The resulting session reusability.
   function Reusability (Result : Submission_Result) return Session_Reusability;

   --  The unsafe choices that were in effect (surfaced from the configuration, so
   --  a successful submission never erases the evidence -- section 4).
   function Unsafe_Choices
     (Result : Submission_Result) return Smtplib.Unsafe.Unsafe_Choice_Set;

   ---------------------------------------------------------------------------
   --  (a) Explicit-session submission
   ---------------------------------------------------------------------------

   --  Run ONE transaction on a caller-opened, ready session (no retry, no
   --  reconnect: the session belongs to the caller). Prepares the transaction
   --  against the session's capabilities and executes it, then classifies reuse.
   --  @param Session The open, ready session (advanced in place).
   --  @param Config The client configuration (its transaction policy is used).
   --  @param Recipients The transaction envelope.
   --  @param Plan The message's serialization plan.
   --  @param Source The raw serialized message source.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Result The submission result (a single attempt).
   procedure Submit_On_Session
     (Session    : in out Sessions.Session;
      Config     : Cfg.Client_Configuration;
      Recipients : Env.Envelope;
      Plan       : Ser.Serialization_Plan;
      Source     : in out Src.Content_Source'Class;
      Context    : Clocks.Operation_Context;
      Result     : out Submission_Result);

   ---------------------------------------------------------------------------
   --  (b) / (d) One-shot raw-source submission with an explicit envelope
   ---------------------------------------------------------------------------

   --  Open a session per the configuration, run the transaction, and drive the
   --  retry policy, streaming the message from a raw serialized Source with an
   --  explicit envelope. The retry driver honours the SAFETY-CRITICAL rules
   --  above: a single-use Source is not retried without spooling.
   --  @param Config The client configuration.
   --  @param Recipients The transaction envelope.
   --  @param Plan The message's serialization plan.
   --  @param Source The raw serialized message source.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Result The submission result (with the full attempt history).
   procedure Submit
     (Config     : Cfg.Client_Configuration;
      Recipients : Env.Envelope;
      Plan       : Ser.Serialization_Plan;
      Source     : in out Src.Content_Source'Class;
      Context    : Clocks.Operation_Context;
      Result     : out Submission_Result);

   ---------------------------------------------------------------------------
   --  (c) Typed-message submission (derives the envelope)
   ---------------------------------------------------------------------------

   --  Submit a finalized message: derive its envelope, plan it under the
   --  configuration's profile and limits, serialize it into a repeatable source
   --  (sealing into a spool when spooling is configured, else a bounded in-memory
   --  source), and drive the retry policy. Because the source is repeatable and
   --  the message identity is frozen (Phase 10), a definite transient
   --  non-acceptance can be retried safely.
   --  @param Config The client configuration.
   --  @param Message The finalized message (read by reference).
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Result The submission result.
   --  @param Options Envelope-wide DSN options for the derived envelope.
   procedure Submit_Message
     (Config  : Cfg.Client_Configuration;
      Message : Msg.Finalized_Message;
      Context : Clocks.Operation_Context;
      Result  : out Submission_Result;
      Options : Env.Envelope_Options := Env.Default_Envelope_Options)
     with Pre => Msg.Is_Finalized (Message);

   ---------------------------------------------------------------------------
   --  (e) Typed-message submission with an explicit envelope
   ---------------------------------------------------------------------------

   --  Submit a finalized message against a caller-supplied envelope (rather than
   --  deriving one), serializing and driving retries as in Submit_Message.
   --  @param Config The client configuration.
   --  @param Message The finalized message (read by reference).
   --  @param Recipients The explicit transaction envelope.
   --  @param Context The clock, deadline, cancellation, and limits in effect.
   --  @param Result The submission result.
   procedure Submit_Message
     (Config     : Cfg.Client_Configuration;
      Message    : Msg.Finalized_Message;
      Recipients : Env.Envelope;
      Context    : Clocks.Operation_Context;
      Result     : out Submission_Result)
     with Pre => Msg.Is_Finalized (Message);

private

   type Attempt_Entry is record
      Number     : Smtplib.Attempt_Count := 1;
      Phase      : Attempt_Phase := Reached_Preparation;
      Outcome    : Submission_Outcome := Sub_Connection_Failed;
      Confidence : Delivery_Confidence := Not_Accepted;
      Warnings   : Natural := 0;
      Decision   : Retry_Decision := Stop_Not_Enabled;
   end record;

   subtype Attempt_Index is Positive range 1 .. Max_Recorded_Attempts;
   type Attempt_Array is array (Attempt_Index) of Attempt_Entry;

   function Default_Submission_Error return Errors.Error is
     (Errors.Make
        (Kind        => Errors.Internal_Error,
         Domain      => Errors.Internal_Domain,
         Phase       => Errors.Preparation_Phase,
         Message_Key => "smtplib.submission.uninitialized"));

   type Submission_Result is record
      Ok         : Boolean := False;
      The_Outcome : Submission_Outcome := Sub_Connection_Failed;
      Conf       : Delivery_Confidence := Not_Accepted;
      Env_Used   : Env.Envelope;
      Has_Txn    : Boolean := False;
      Txn_Result : Txn.Transaction_Result;
      Attempts   : Attempt_Array := [others => <>];
      Att_Count  : Natural := 0;
      Notes      : Results.Warning_List := Results.No_Warnings;
      Err        : Errors.Error := Default_Submission_Error;
      Has_Error  : Boolean := False;
      Reuse      : Session_Reusability := Closed;
      Unsafe_Set : Smtplib.Unsafe.Unsafe_Choice_Set :=
        Smtplib.Unsafe.No_Unsafe_Choices;
   end record;

   function Is_Success (Result : Submission_Result) return Boolean is
     (Result.Ok);
   function Outcome (Result : Submission_Result) return Submission_Outcome is
     (Result.The_Outcome);
   function Confidence (Result : Submission_Result) return Delivery_Confidence is
     (Result.Conf);
   function Envelope (Result : Submission_Result) return Env.Envelope is
     (Result.Env_Used);
   function Has_Transaction (Result : Submission_Result) return Boolean is
     (Result.Has_Txn);
   function Transaction
     (Result : Submission_Result) return Txn.Transaction_Result is
     (Result.Txn_Result);
   function Boundary (Result : Submission_Result) return Txn.Content_Boundary is
     (Txn.Boundary (Result.Txn_Result));
   function Attempt_Count (Result : Submission_Result) return Natural is
     (Result.Att_Count);
   function Attempt_Number
     (Result : Submission_Result; Index : Positive) return Smtplib.Attempt_Count is
     (Result.Attempts (Index).Number);
   function Attempt_Phase_Reached
     (Result : Submission_Result; Index : Positive) return Attempt_Phase is
     (Result.Attempts (Index).Phase);
   function Attempt_Outcome
     (Result : Submission_Result; Index : Positive) return Submission_Outcome is
     (Result.Attempts (Index).Outcome);
   function Attempt_Confidence
     (Result : Submission_Result; Index : Positive) return Delivery_Confidence is
     (Result.Attempts (Index).Confidence);
   function Attempt_Warning_Count
     (Result : Submission_Result; Index : Positive) return Natural is
     (Result.Attempts (Index).Warnings);
   function Attempt_Decision
     (Result : Submission_Result; Index : Positive) return Retry_Decision is
     (Result.Attempts (Index).Decision);
   function Warnings (Result : Submission_Result) return Results.Warning_List is
     (Result.Notes);
   function Error (Result : Submission_Result) return Errors.Error is
     (Result.Err);
   function Reusability
     (Result : Submission_Result) return Session_Reusability is (Result.Reuse);
   function Unsafe_Choices
     (Result : Submission_Result) return Smtplib.Unsafe.Unsafe_Choice_Set is
     (Result.Unsafe_Set);

end Smtplib.Submission;
