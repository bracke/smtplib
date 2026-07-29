--  Smtplib.Protocol.State_Machine -- body: the central transition validator.

package body Smtplib.Protocol.State_Machine is

   package Cmd renames Smtplib.Protocol.Commands;
   package PR renames Smtplib.Protocol_Replies;

   use type Cmd.Verb;
   use all type PR.Reply_Class;

   ---------------------------------------------------------------------------
   --  Decision constructors
   ---------------------------------------------------------------------------

   function Go (M : Machine) return Decision is
     (Accepted => True, Next => M)
     with SPARK_Mode => On;

   function Reject (R : Reject_Reason) return Decision is
     (Accepted => False, Reason => R)
     with SPARK_Mode => On;

   ---------------------------------------------------------------------------
   --  Coarse projection
   ---------------------------------------------------------------------------

   function Project (S : Protocol_State) return Session_State is
     (case S is
         when Init | Closed => Session_Closed,
         when Resolving | Connecting | Proxy_Negotiating | Tls_Negotiating
            | Connected => Session_Opening,
         when Greeted | Ehlo_Sent | Starttls_Requested | Authenticating =>
            Session_Negotiating,
         when Ready => Session_Ready,
         when Mail_Sent | Rcpt_Sent | Data_Command_Sent | Data_Body
            | Data_Awaiting_Final | Bdat_Sending => Session_Transaction_Active,
         when Reset_Sent => Session_Reset_Required,
         when Quit_Sent => Session_Closing,
         when Failed => Session_Failed);

   ---------------------------------------------------------------------------
   --  Signal transitions
   ---------------------------------------------------------------------------

   function Evaluate_Signal
     (M : Machine; S : Transport_Signal) return Decision
     with SPARK_Mode => On
   is
      N : Machine := M;
   begin
      --  Closing and transport failure apply from any state.
      if S = Sig_Closed then
         N.Fine := Closed;
         return Go (N);
      elsif S = Sig_Transport_Failed then
         N.Fine := Failed;
         return Go (N);
      end if;

      if M.Fine in Failed | Closed then
         return Reject (Not_Alive);
      end if;

      case S is
         when Sig_Resolving =>
            if M.Fine = Init then
               N.Fine := Resolving;
               return Go (N);
            end if;
         when Sig_Connecting =>
            if M.Fine = Resolving then
               N.Fine := Connecting;
               return Go (N);
            end if;
         when Sig_Proxy_Done =>
            if M.Fine = Connecting then
               N.Fine := Proxy_Negotiating;
               return Go (N);
            end if;
         when Sig_Tls_Established =>
            if M.Fine in Connecting | Proxy_Negotiating then
               N.Tls := True;
               N.Fine := Tls_Negotiating;
               return Go (N);
            elsif M.Fine = Starttls_Requested and then not M.Awaiting then
               --  STARTTLS was acknowledged (positive reply already seen) and
               --  the TLS handshake has now completed: a fresh EHLO is due.
               N.Tls := True;
               N.Fine := Greeted;
               return Go (N);
            end if;
         when Sig_Connected =>
            if M.Fine in Connecting | Proxy_Negotiating | Tls_Negotiating then
               N.Fine := Connected;
               return Go (N);
            end if;
         when Sig_Data_Terminator =>
            if M.Fine = Data_Body then
               N.Fine := Data_Awaiting_Final;
               N.Awaiting := True;
               return Go (N);
            end if;
         when Sig_Closed | Sig_Transport_Failed =>
            null;  --  handled above; unreachable here
      end case;
      return Reject (Signal_In_Wrong_State);
   end Evaluate_Signal;

   ---------------------------------------------------------------------------
   --  Command transitions (invariant SMTP-001: reject before any wire write)
   ---------------------------------------------------------------------------

   function Evaluate_Command
     (M : Machine; Event : Client_Event) return Decision
     with SPARK_Mode => On,
          Pre => Event.Category = Command_Event
   is
      N : Machine := M;
      V : constant Cmd.Verb := Event.Verb;
   begin
      if M.Fine in Failed | Closed then
         return Reject (Not_Alive);
      end if;

      --  V1 sends one command and awaits its reply before the next: a command
      --  while a reply is still outstanding is refused (no pipelining yet).
      if M.Awaiting then
         return Reject (Awaiting_A_Reply);
      end if;

      case V is
         when Cmd.Verb_Ehlo | Cmd.Verb_Helo =>
            if M.Fine = Greeted then
               N.Fine := Ehlo_Sent;
               N.Awaiting := True;
               return Go (N);
            end if;
            return Reject (Command_In_Wrong_State);

         when Cmd.Verb_Mail =>
            if M.Fine = Ready then
               N.Fine := Mail_Sent;
               N.Awaiting := True;
               N.Recipient := False;
               N.Bdat_Last_Sent := False;
               return Go (N);
            end if;
            return Reject (Mail_Before_Ready);

         when Cmd.Verb_Rcpt =>
            if M.Fine = Mail_Sent or else M.Fine = Rcpt_Sent then
               N.Fine := Rcpt_Sent;
               N.Awaiting := True;
               return Go (N);
            end if;
            return Reject (Rcpt_Before_Mail);

         when Cmd.Verb_Data =>
            if M.Fine = Rcpt_Sent and then M.Recipient then
               N.Fine := Data_Command_Sent;
               N.Awaiting := True;
               return Go (N);
            end if;
            return Reject (Data_Without_Recipient);

         when Cmd.Verb_Bdat =>
            if (M.Fine = Rcpt_Sent and then M.Recipient)
              or else M.Fine = Bdat_Sending
            then
               N.Fine := Bdat_Sending;
               N.Awaiting := True;
               N.Bdat_Last_Sent := Event.Bdat_Last;
               return Go (N);
            end if;
            return Reject (Data_Without_Recipient);

         when Cmd.Verb_Auth =>
            if M.Fine = Ready then
               if M.Authed then
                  return Reject (Auth_Already_Done);
               end if;
               N.Fine := Authenticating;
               N.Awaiting := True;
               return Go (N);
            end if;
            if M.Fine in Mail_Sent | Rcpt_Sent | Data_Command_Sent
              | Data_Body | Data_Awaiting_Final | Bdat_Sending
            then
               return Reject (Auth_In_Transaction);
            end if;
            return Reject (Command_In_Wrong_State);

         when Cmd.Verb_Starttls =>
            if M.Fine = Ready or else M.Fine = Greeted then
               if M.Tls then
                  return Reject (Starttls_Already_Active);
               end if;
               if M.Authed then
                  return Reject (Starttls_After_Auth);
               end if;
               N.Fine := Starttls_Requested;
               N.Awaiting := True;
               return Go (N);
            end if;
            if M.Fine in Mail_Sent | Rcpt_Sent | Data_Command_Sent
              | Data_Body | Data_Awaiting_Final | Bdat_Sending
            then
               return Reject (Starttls_In_Transaction);
            end if;
            return Reject (Command_In_Wrong_State);

         when Cmd.Verb_Rset =>
            if M.Fine in Ready | Mail_Sent | Rcpt_Sent | Bdat_Sending then
               N.Fine := Reset_Sent;
               N.Awaiting := True;
               return Go (N);
            end if;
            return Reject (Command_In_Wrong_State);

         when Cmd.Verb_Noop =>
            if M.Fine in Ready | Greeted then
               N.Awaiting := True;   --  state unchanged; awaits a 250
               return Go (N);
            end if;
            return Reject (Command_In_Wrong_State);

         when Cmd.Verb_Quit =>
            if M.Fine in Greeted | Ready | Mail_Sent | Rcpt_Sent | Bdat_Sending
            then
               N.Fine := Quit_Sent;
               N.Awaiting := True;
               return Go (N);
            end if;
            return Reject (Command_In_Wrong_State);
      end case;
   end Evaluate_Command;

   ---------------------------------------------------------------------------
   --  Reply transitions
   ---------------------------------------------------------------------------

   function Evaluate_Reply
     (M : Machine; C : PR.Reply_Class) return Decision
     with SPARK_Mode => On
   is
      N   : Machine := M;
      Pos : constant Boolean := C = Positive_Completion;
      Int : constant Boolean := C = Positive_Intermediate;
      Neg : constant Boolean := C in Transient_Negative | Permanent_Negative;
   begin
      if M.Fine in Failed | Closed then
         return Reject (Not_Alive);
      end if;

      case M.Fine is
         when Connected =>
            if Pos then
               N.Fine := Greeted;
            else
               N.Fine := Failed;
            end if;
            return Go (N);

         when Ehlo_Sent =>
            if Pos then
               N.Fine := Ready;
               N.Awaiting := False;
               N.Greeting_Done := True;
            elsif Neg then
               N.Fine := Greeted;      --  allow the HELO fallback
               N.Awaiting := False;
            else
               N.Fine := Failed;
            end if;
            return Go (N);

         when Starttls_Requested =>
            if not M.Awaiting then
               return Reject (Desynchronized);
            end if;
            if Pos then
               N.Awaiting := False;    --  acknowledged; await Tls_Established
            else
               N.Fine := Ready;        --  declined; continue in plaintext
               N.Awaiting := False;
            end if;
            return Go (N);

         when Authenticating =>
            if not M.Awaiting then
               return Reject (Desynchronized);
            end if;
            if Pos then
               N.Fine := Ready;
               N.Awaiting := False;
               N.Authed := True;
            elsif Int then
               null;                   --  334 challenge: stay, still awaiting
            else
               N.Fine := Ready;        --  auth failed; session stays open
               N.Awaiting := False;
            end if;
            return Go (N);

         when Mail_Sent =>
            if not M.Awaiting then
               return Reject (Desynchronized);
            end if;
            if Pos then
               N.Awaiting := False;    --  sender established; RCPT may follow
            else
               N.Fine := Ready;        --  transaction never opened
               N.Awaiting := False;
               N.Recipient := False;
            end if;
            return Go (N);

         when Rcpt_Sent =>
            if not M.Awaiting then
               return Reject (Desynchronized);
            end if;
            N.Awaiting := False;
            if Pos then
               N.Recipient := True;
            end if;
            --  A rejected recipient leaves the transaction open (partial
            --  acceptance); Recipient is unchanged.
            return Go (N);

         when Data_Command_Sent =>
            if Int then
               N.Fine := Data_Body;    --  354: open the source, stream the body
               N.Awaiting := False;
            elsif Neg then
               N.Fine := Ready;        --  DATA refused; transaction ends
               N.Awaiting := False;
               N.Recipient := False;
            else
               N.Fine := Failed;       --  a 2xx here is a protocol violation
            end if;
            return Go (N);

         when Data_Awaiting_Final =>
            if not M.Awaiting then
               return Reject (Desynchronized);
            end if;
            --  Accepted or rejected, the transaction is over; delivery
            --  confidence is tracked by the session, not the state.
            N.Fine := Ready;
            N.Awaiting := False;
            N.Recipient := False;
            return Go (N);

         when Bdat_Sending =>
            if not M.Awaiting then
               return Reject (Desynchronized);
            end if;
            if Pos then
               N.Awaiting := False;
               if M.Bdat_Last_Sent then
                  N.Fine := Ready;     --  the LAST chunk was accepted
                  N.Recipient := False;
                  N.Bdat_Last_Sent := False;
               end if;
            else
               N.Fine := Ready;        --  a chunk was rejected; abort the txn
               N.Awaiting := False;
               N.Recipient := False;
               N.Bdat_Last_Sent := False;
            end if;
            return Go (N);

         when Reset_Sent =>
            if Pos then
               N.Fine := Ready;
               N.Awaiting := False;
               N.Recipient := False;
            else
               N.Fine := Failed;       --  RSET must not fail; treat as desync
            end if;
            return Go (N);

         when Quit_Sent =>
            N.Fine := Closed;
            return Go (N);

         when Ready | Greeted =>
            if M.Awaiting then
               N.Awaiting := False;    --  an outstanding NOOP is acknowledged
               return Go (N);
            end if;
            return Reject (Desynchronized);

         when Init | Resolving | Connecting | Proxy_Negotiating
            | Tls_Negotiating | Data_Body | Failed | Closed =>
            return Reject (Reply_In_Wrong_State);
      end case;
   end Evaluate_Reply;

   ---------------------------------------------------------------------------
   --  The central validator
   ---------------------------------------------------------------------------

   function Evaluate (M : Machine; Event : Client_Event) return Decision is
   begin
      case Event.Category is
         when Command_Event =>
            return Evaluate_Command (M, Event);
         when Reply_Event =>
            return Evaluate_Reply (M, Event.Class);
         when Signal_Event =>
            return Evaluate_Signal (M, Event.Signal);
      end case;
   end Evaluate;

   ---------------------------------------------------------------------------
   --  Apply
   ---------------------------------------------------------------------------

   procedure Step
     (M        : in out Machine;
      Event    : Client_Event;
      Accepted : out Boolean;
      Reason   : out Reject_Reason)
   is
      D : constant Decision := Evaluate (M, Event);
   begin
      if D.Accepted then
         M := D.Next;
         Accepted := True;
         Reason := No_Reason;
      else
         Accepted := False;
         Reason := D.Reason;
      end if;
   end Step;

   ---------------------------------------------------------------------------
   --  Error mapping
   ---------------------------------------------------------------------------

   function To_Error
     (Reason : Reject_Reason) return Smtplib.Errors.Error
   is
      function Phase_Of return Smtplib.Errors.Operation_Phase is
        (case Reason is
            when Mail_Before_Ready       => Smtplib.Errors.Sender_Phase,
            when Rcpt_Before_Mail        => Smtplib.Errors.Recipient_Phase,
            when Data_Without_Recipient  => Smtplib.Errors.Data_Command_Phase,
            when Auth_In_Transaction
               | Auth_Already_Done       => Smtplib.Errors.Authentication_Phase,
            when Starttls_After_Auth
               | Starttls_In_Transaction
               | Starttls_Already_Active => Smtplib.Errors.Tls_Phase,
            when others                  => Smtplib.Errors.Greeting_Phase);
   begin
      return Smtplib.Errors.With_Argument
        (Smtplib.Errors.Make
           (Kind        => Smtplib.Errors.Conflict,
            Domain      => Smtplib.Errors.Smtp_Protocol_Domain,
            Phase       => Phase_Of,
            Message_Key => "smtplib.protocol.illegal-transition"),
         Name  => "reason",
         Value => Reject_Reason'Image (Reason));
   end To_Error;

end Smtplib.Protocol.State_Machine;
