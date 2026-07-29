--  Smtplib.Submission -- implementation: the send API and the safety-critical
--  retry driver.
with Smtplib.Serialization.Sinks;
with Smtplib.Spooling;

package body Smtplib.Submission is

   package Sess renames Smtplib.Sessions;
   package U renames Smtplib.Unsafe;
   package Sp renames Smtplib.Spooling;
   package Sinks renames Smtplib.Serialization.Sinks;

   use type Txn.Delivery_Outcome;

   --  The largest message the in-memory (no-spool) typed-message path holds.
   --  A larger message must be sealed into a spool or submitted through the
   --  raw-source form. Bounded by construction (invariant CORE-003).
   Max_Inline : constant := 262_144;

   ---------------------------------------------------------------------------
   --  Retry eligibility (SAFETY-CRITICAL) -- invariants SUBMIT-001..003
   ---------------------------------------------------------------------------

   function Classify_Retry (Inputs : Retry_Inputs) return Retry_Decision is
   begin
      --  Cancellation always wins: never begin another attempt.
      if Inputs.Cancelled then
         return Stop_Cancelled;
      end if;

      --  An invalid local preparation is a caller fault, never transient:
      --  retrying cannot help (section 38, "invalid local preparation").
      if Inputs.Local_Error then
         return Stop_Local_Error;
      end if;

      --  Delivery confidence is the pivot (invariant SUBMIT-001).
      case Inputs.Confidence is
         when Txn.Outcome_Accepted =>
            --  The server took responsibility (possibly for a subset of
            --  recipients under a partial success). Retrying would duplicate.
            return Stop_Delivered;

         when Txn.Outcome_Not_Accepted_Permanent =>
            --  A definite 5xx rejection. Retrying cannot succeed.
            return Stop_Permanent;

         when Txn.Outcome_Unknown =>
            --  Acceptance is UNCERTAIN: the message may already be delivered, so
            --  an automatic retry risks a duplicate. Refused by default
            --  (section 4, "no retry after unknown acceptance"); only an
            --  explicit, traceable duplicate-risk acknowledgement overrides it.
            if not Inputs.Duplicate_Risk_Ack then
               return Stop_Unknown;
            end if;
            --  With the acknowledgement the caller has accepted the duplicate
            --  risk; fall through to the common eligibility gate.

         when Txn.Outcome_Not_Accepted_Transient =>
            --  A definite transient non-acceptance (4xx, or a failure BEFORE the
            --  content terminator was fully written). The server did not take
            --  responsibility, so a retry cannot duplicate. Fall through.
            null;
      end case;

      --  SUBMIT-003: a partially accepted transaction is never retried
      --  wholesale. If any recipient was accepted this attempt, re-sending the
      --  whole message would duplicate to those recipients. (Under the
      --  duplicate-risk acknowledgement the caller has opted into exactly this
      --  for the Unknown case; for a plain transient we still refuse.)
      if Inputs.Accepted_This_Attempt > 0 and then not Inputs.Duplicate_Risk_Ack
      then
         return Stop_Partial;
      end if;

      --  Automatic retry must be enabled by policy.
      if not Inputs.Enabled then
         return Stop_Not_Enabled;
      end if;

      --  The source must be repeatable or sealed; a single-use source cannot
      --  back a retry without spooling.
      if not Inputs.Source_Repeatable then
         return Stop_Nonrepeatable;
      end if;

      --  Message identity (Date, Message-ID, MIME boundaries) must be stable
      --  across attempts (invariant SUBMIT-002).
      if not Inputs.Identity_Stable then
         return Stop_Unstable_Identity;
      end if;

      --  The attempt limit must permit another attempt.
      if Inputs.Attempt_Number >= Inputs.Max_Attempts then
         return Stop_Attempt_Limit;
      end if;

      return Retry_Eligible;
   end Classify_Retry;

   ---------------------------------------------------------------------------
   --  Recipient accessors (need the transaction result)
   ---------------------------------------------------------------------------

   function Recipient_Result_Count (Result : Submission_Result) return Natural is
     (if Result.Has_Txn
      then Txn.Recipient_Result_Count (Result.Txn_Result) else 0);

   function Recipient_Outcome
     (Result : Submission_Result; Index : Positive) return Txn.Recipient_Result is
     (Txn.Recipient_Outcome (Result.Txn_Result, Index));

   ---------------------------------------------------------------------------
   --  Mapping helpers
   ---------------------------------------------------------------------------

   function To_Confidence (O : Txn.Delivery_Outcome) return Delivery_Confidence is
     (case O is
         when Txn.Outcome_Accepted => Confirmed_Accepted,
         when Txn.Outcome_Unknown  => Unknown,
         when others               => Not_Accepted);

   function To_Outcome (TR : Txn.Transaction_Result) return Submission_Outcome is
     (case Txn.Confidence (TR) is
         when Txn.Outcome_Accepted =>
           (if Txn.Accepted_Count (TR) < Txn.Recipient_Result_Count (TR)
            then Sub_Partial else Sub_Accepted),
         when Txn.Outcome_Not_Accepted_Transient => Sub_Not_Accepted_Transient,
         when Txn.Outcome_Not_Accepted_Permanent => Sub_Not_Accepted_Permanent,
         when Txn.Outcome_Unknown                => Sub_Unknown);

   ---------------------------------------------------------------------------
   --  Attempt history
   ---------------------------------------------------------------------------

   procedure Record_Attempt
     (Result     : in out Submission_Result;
      Number     : Smtplib.Attempt_Count;
      Phase      : Attempt_Phase;
      Outcome    : Submission_Outcome;
      Confidence : Delivery_Confidence;
      Warnings   : Natural;
      Decision   : Retry_Decision) is
   begin
      if Result.Att_Count < Max_Recorded_Attempts then
         Result.Att_Count := Result.Att_Count + 1;
         Result.Attempts (Result.Att_Count) :=
           (Number     => Number,
            Phase      => Phase,
            Outcome    => Outcome,
            Confidence => Confidence,
            Warnings   => Warnings,
            Decision   => Decision);
      end if;
   end Record_Attempt;

   procedure Fill_From_Txn
     (Result : in out Submission_Result; TR : Txn.Transaction_Result) is
   begin
      Result.Has_Txn     := True;
      Result.Txn_Result  := TR;
      Result.The_Outcome := To_Outcome (TR);
      Result.Conf        := To_Confidence (Txn.Confidence (TR));
      if not Txn.Is_Success (TR) then
         Result.Err       := Txn.Error (TR);
         Result.Has_Error := True;
      end if;
   end Fill_From_Txn;

   function Inputs_From_Txn
     (TR                : Txn.Transaction_Result;
      Config            : Cfg.Client_Configuration;
      Repeatable, Stable : Boolean;
      Attempt, Max_Att  : Smtplib.Attempt_Count;
      Cancelled         : Boolean) return Retry_Inputs
   is
      Retry_Pol : constant Cfg.Retry_Policy := Cfg.Retry (Config);
   begin
      return
        (Confidence            => Txn.Confidence (TR),
         Accepted_This_Attempt => Txn.Accepted_Count (TR),
         Source_Repeatable     => Repeatable,
         Identity_Stable       => Stable,
         Attempt_Number        => Attempt,
         Max_Attempts          => Max_Att,
         Cancelled             => Cancelled,
         Enabled               => Retry_Pol.Enabled,
         Local_Error           => False,
         Duplicate_Risk_Ack    =>
           U.Is_Acknowledged (Retry_Pol.Duplicate_Risk));
   end Inputs_From_Txn;

   ---------------------------------------------------------------------------
   --  Result preamble (shared: envelope, unsafe choices, config warnings)
   ---------------------------------------------------------------------------

   procedure Begin_Result
     (Result     : out Submission_Result;
      Config     : Cfg.Client_Configuration;
      Recipients : Env.Envelope) is
   begin
      Result.Env_Used   := Recipients;
      Result.Unsafe_Set := Cfg.Unsafe_Choices (Config);
      Result.Notes      := Cfg.Warnings (Config);
   end Begin_Result;

   ---------------------------------------------------------------------------
   --  (a) Explicit-session submission (single attempt, no reconnect)
   ---------------------------------------------------------------------------

   procedure Submit_On_Session
     (Session    : in out Sess.Session;
      Config     : Cfg.Client_Configuration;
      Recipients : Env.Envelope;
      Plan       : Ser.Serialization_Plan;
      Source     : in out Src.Content_Source'Class;
      Context    : Clocks.Operation_Context;
      Result     : out Submission_Result)
   is
      PO : constant Txn.Prepare_Outcome :=
        Txn.Prepare
          (Sess.Capabilities (Session), Recipients, Plan,
           Cfg.Transaction_Policy (Config));
   begin
      Begin_Result (Result, Config, Recipients);

      if not Txn.Is_Success (PO) then
         Result.The_Outcome := Sub_Preparation_Failed;
         Result.Conf        := Not_Accepted;
         Result.Err         := Txn.Error (PO);
         Result.Has_Error   := True;
         Result.Reuse       := Sess.Reusability (Session);
         Record_Attempt
           (Result, 1, Reached_Preparation, Sub_Preparation_Failed,
            Not_Accepted, Results.Length (Txn.Warnings (PO)), Stop_Local_Error);
         return;
      end if;

      declare
         TR : Txn.Transaction_Result;
      begin
         Txn.Execute
           (Session, Txn.Value (PO), Recipients, Source, Context, TR);
         Fill_From_Txn (Result, TR);
         Result.Reuse :=
           (if Txn.Advises_Reconnect (TR) then Must_Reconnect
            else Sess.Reusability (Session));
         Record_Attempt
           (Result, 1, Reached_Final, To_Outcome (TR),
            To_Confidence (Txn.Confidence (TR)),
            Results.Length (Txn.Warnings (TR)),
            Classify_Retry
              (Inputs_From_Txn
                 (TR, Config, Src.Is_Repeatable (Source),
                  Src.Is_Stable (Source), 1, 1,
                  Clocks.Cancel_Requested (Context))));
      end;
      Result.Ok := Result.The_Outcome in Sub_Accepted | Sub_Partial;
   end Submit_On_Session;

   ---------------------------------------------------------------------------
   --  (b) / (d) One-shot raw-source submission with the retry driver
   ---------------------------------------------------------------------------

   procedure Submit
     (Config     : Cfg.Client_Configuration;
      Recipients : Env.Envelope;
      Plan       : Ser.Serialization_Plan;
      Source     : in out Src.Content_Source'Class;
      Context    : Clocks.Operation_Context;
      Result     : out Submission_Result)
   is
      Retry_Pol  : constant Cfg.Retry_Policy := Cfg.Retry (Config);
      Repeatable : constant Boolean := Src.Is_Repeatable (Source);
      Stable     : constant Boolean := Src.Is_Stable (Source);
      Dup_Ack    : constant Boolean :=
        U.Is_Acknowledged (Retry_Pol.Duplicate_Risk);
      Eff_Max    : constant Smtplib.Attempt_Count :=
        Smtplib.Attempt_Count'Min
          (Retry_Pol.Max_Attempts, Smtplib.Attempt_Count (Max_Recorded_Attempts));
      Att        : Smtplib.Attempt_Count := 1;
      Done       : Boolean := False;
   begin
      Begin_Result (Result, Config, Recipients);

      while not Done loop
         declare
            Sess_Obj : Sess.Session;
            Open_R   : Sess.Open_Result;
            Decision : Retry_Decision;
         begin
            Sess.Open
              (Sess_Obj, Cfg.To_Session_Config (Config),
               Cfg.To_Session_Backends (Config), Context, Open_R);

            if not Sess.Is_Open (Open_R) then
               --  A connection/open failure BEFORE any content is a definite
               --  transient non-acceptance (safe to retry).
               declare
                  In_R : constant Retry_Inputs :=
                    (Confidence            => Txn.Outcome_Not_Accepted_Transient,
                     Accepted_This_Attempt => 0,
                     Source_Repeatable     => Repeatable,
                     Identity_Stable       => Stable,
                     Attempt_Number        => Att,
                     Max_Attempts          => Eff_Max,
                     Cancelled             => Clocks.Cancel_Requested (Context),
                     Enabled               => Retry_Pol.Enabled,
                     Local_Error           => False,
                     Duplicate_Risk_Ack    => Dup_Ack);
               begin
                  Decision := Classify_Retry (In_R);
                  Result.The_Outcome := Sub_Connection_Failed;
                  Result.Conf        := Not_Accepted;
                  Result.Err         := Sess.Error (Open_R);
                  Result.Has_Error   := True;
                  Result.Reuse       := Sess.Reusability (Open_R);
                  Record_Attempt
                    (Result, Att, Reached_Connection, Sub_Connection_Failed,
                     Not_Accepted, Results.Length (Sess.Warnings (Open_R)),
                     Decision);
               end;
               Sess.Close (Sess_Obj);

            else
               declare
                  PO : constant Txn.Prepare_Outcome :=
                    Txn.Prepare
                      (Sess.Capabilities (Sess_Obj), Recipients, Plan,
                       Cfg.Transaction_Policy (Config));
               begin
                  if not Txn.Is_Success (PO) then
                     --  Invalid local preparation: never retried.
                     Result.The_Outcome := Sub_Preparation_Failed;
                     Result.Conf        := Not_Accepted;
                     Result.Err         := Txn.Error (PO);
                     Result.Has_Error   := True;
                     Result.Reuse       := Sess.Reusability (Sess_Obj);
                     Decision := Stop_Local_Error;
                     Record_Attempt
                       (Result, Att, Reached_Preparation, Sub_Preparation_Failed,
                        Not_Accepted, Results.Length (Txn.Warnings (PO)),
                        Decision);
                     Sess.Close (Sess_Obj);
                  else
                     declare
                        TR : Txn.Transaction_Result;
                     begin
                        Txn.Execute
                          (Sess_Obj, Txn.Value (PO), Recipients, Source,
                           Context, TR);
                        Decision :=
                          Classify_Retry
                            (Inputs_From_Txn
                               (TR, Config, Repeatable, Stable, Att, Eff_Max,
                                Clocks.Cancel_Requested (Context)));
                        Fill_From_Txn (Result, TR);
                        Result.Reuse :=
                          (if Txn.Advises_Reconnect (TR) then Must_Reconnect
                           else Sess.Reusability (Sess_Obj));
                        Record_Attempt
                          (Result, Att, Reached_Final, To_Outcome (TR),
                           To_Confidence (Txn.Confidence (TR)),
                           Results.Length (Txn.Warnings (TR)), Decision);
                        Sess.Close (Sess_Obj);
                     end;
                  end if;
               end;
            end if;

            if Decision = Retry_Eligible then
               Att := Att + 1;
            else
               Done := True;
            end if;
         end;
      end loop;

      Result.Ok := Result.The_Outcome in Sub_Accepted | Sub_Partial;
   end Submit;

   ---------------------------------------------------------------------------
   --  In-memory source for the typed-message (no-spool) path
   ---------------------------------------------------------------------------

   type Inline_Source is limited new Src.Content_Source with record
      Data   : aliased Octet_Array (1 .. Max_Inline) := [others => 0];
      Used   : Natural := 0;
      Cursor : Natural := 0;
      Opened : Boolean := False;
   end record;

   overriding function Capabilities
     (S : Inline_Source) return Src.Source_Capabilities is
     (Repeatability => Random_Access,
      Size          => Exact_Size (Octet_Count (S.Used)),
      Seekable      => True,
      Stability     => Src.Stable);

   overriding procedure Open
     (S : in out Inline_Source; Context : Src.Operation_Context;
      Result : out Src.Open_Outcome);
   overriding procedure Read
     (S : in out Inline_Source; Into : out Octet_Array;
      Last : out Natural; Status : out Src.Read_Outcome);
   overriding procedure Close (S : in out Inline_Source);
   overriding function Last_Error (S : Inline_Source) return Errors.Error is
     (Src.Source_Error ("smtplib.submission.inline-source"));

   overriding procedure Open
     (S : in out Inline_Source; Context : Src.Operation_Context;
      Result : out Src.Open_Outcome)
   is
      pragma Unreferenced (Context);
   begin
      S.Cursor := 0;
      S.Opened := True;
      Result   := Src.Opened;
   end Open;

   overriding procedure Read
     (S : in out Inline_Source; Into : out Octet_Array;
      Last : out Natural; Status : out Src.Read_Outcome) is
   begin
      if S.Cursor >= S.Used then
         Last   := Into'First - 1;
         Status := Src.End_Of_Data;
         return;
      end if;
      declare
         N : constant Natural := Natural'Min (Into'Length, S.Used - S.Cursor);
      begin
         Into (Into'First .. Into'First + N - 1) :=
           S.Data (S.Cursor + 1 .. S.Cursor + N);
         Last     := Into'First + N - 1;
         S.Cursor := S.Cursor + N;
         Status   := Src.Data_Available;
      end;
   end Read;

   overriding procedure Close (S : in out Inline_Source) is
   begin
      S.Opened := False;
   end Close;

   procedure Fail_Preparation
     (Result     : out Submission_Result;
      Config     : Cfg.Client_Configuration;
      Recipients : Env.Envelope;
      Err        : Errors.Error) is
   begin
      Begin_Result (Result, Config, Recipients);
      Result.The_Outcome := Sub_Preparation_Failed;
      Result.Conf        := Not_Accepted;
      Result.Err         := Err;
      Result.Has_Error   := True;
      Record_Attempt
        (Result, 1, Reached_Preparation, Sub_Preparation_Failed,
         Not_Accepted, 0, Stop_Local_Error);
   end Fail_Preparation;

   ---------------------------------------------------------------------------
   --  (e) Typed-message submission with an explicit envelope
   ---------------------------------------------------------------------------

   procedure Submit_Message
     (Config     : Cfg.Client_Configuration;
      Message    : Msg.Finalized_Message;
      Recipients : Env.Envelope;
      Context    : Clocks.Operation_Context;
      Result     : out Submission_Result)
   is
      PO : constant Ser.Plan_Outcome :=
        Ser.Plan
          (Message, Cfg.Serialization_Profile (Config), Cfg.Limits (Config));
   begin
      if not Ser.Is_Success (PO) then
         Fail_Preparation (Result, Config, Recipients, Ser.Error (PO));
         return;
      end if;

      declare
         Plan : constant Ser.Serialization_Plan := Ser.Value (PO);
      begin
         if Sp.Is_Permitted (Cfg.Spool (Config))
           and then Cfg.Runtime_Random (Config) /= null
         then
            --  Seal into a spool: a byte-stable, repeatable, exact-size source.
            declare
               Sealed  : Sp.Sealed_Message;
               Seal_Out : Sp.Seal_Outcome;
            begin
               Sp.Seal
                 (Message => Message,
                  Plan    => Plan,
                  Policy  => Cfg.Spool (Config),
                  Random  => Cfg.Runtime_Random (Config).all,
                  Sealed  => Sealed,
                  Outcome => Seal_Out);
               if not Sp.Is_Success (Seal_Out) then
                  Fail_Preparation
                    (Result, Config, Recipients, Sp.Error (Seal_Out));
                  return;
               end if;
               Submit (Config, Recipients, Plan, Sealed, Context, Result);
            end;
         else
            --  Serialize into a bounded in-memory repeatable source.
            declare
               The_Source : Inline_Source;
               Buf        : aliased Octet_Array := [1 .. Max_Inline => 0];
               Sink       : Sinks.Memory_Sink (Buf'Access);
               SO         : Ser.Serialize_Outcome;
            begin
               Ser.Serialize (Message, Plan, Sink, Ser.Default_Context, SO);
               if not Ser.Is_Success (SO) or else Sinks.Overflowed (Sink) then
                  Fail_Preparation
                    (Result, Config, Recipients,
                     (if Sinks.Overflowed (Sink)
                      then Src.Source_Error
                             ("smtplib.submission.message-too-large-for-inline")
                      else Ser.Error (SO)));
                  return;
               end if;
               The_Source.Used := Sinks.Length (Sink);
               The_Source.Data (1 .. The_Source.Used) :=
                 Buf (1 .. The_Source.Used);
               Submit (Config, Recipients, Plan, The_Source, Context, Result);
            end;
         end if;
      end;
   end Submit_Message;

   ---------------------------------------------------------------------------
   --  (c) Typed-message submission (derives the envelope)
   ---------------------------------------------------------------------------

   procedure Submit_Message
     (Config  : Cfg.Client_Configuration;
      Message : Msg.Finalized_Message;
      Context : Clocks.Operation_Context;
      Result  : out Submission_Result;
      Options : Env.Envelope_Options := Env.Default_Envelope_Options)
   is
      EO : constant Msg.Envelope_Outcome := Msg.Derive_Envelope (Message, Options);
      Empty_Env : Env.Envelope;
   begin
      if not Msg.Is_Success (EO) then
         Fail_Preparation (Result, Config, Empty_Env, Msg.Error (EO));
         return;
      end if;
      Submit_Message (Config, Message, Msg.Value (EO), Context, Result);
   end Submit_Message;

end Smtplib.Submission;
