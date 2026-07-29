--  Smtplib.Protocol.State_Machine -- the explicit SMTP client protocol state
--  machine and its central transition validator (section 27).
--
--  The client's protocol position is an explicit, deterministic fine-grained
--  state (Protocol_State) refined by a handful of orthogonal facts the state
--  alone cannot carry: whether a reply is outstanding, whether TLS is active,
--  whether authentication has succeeded, whether the greeting handshake
--  completed, whether at least one recipient of the current transaction was
--  accepted, and whether the final BDAT chunk has been sent. Together these form
--  a Machine value.
--
--  Every move is decided by ONE pure function, Evaluate: given the current
--  Machine and an event -- a command the client wants to send, a reply class the
--  server returned, or a transport signal -- it returns either the exact next
--  Machine or a typed rejection. It performs no I/O and touches no wire; it only
--  decides. This is the invariant SMTP-001 enforcement point: an illegal command
--  is rejected here, BEFORE the session serializes or writes anything (mirroring
--  the central-transition-validator discipline of Jobs.Transitions). Evaluate is
--  a GNATprove target and is written in SPARK_Mode; the mutating Step and the
--  error mapping are ordinary code that call it.
--
--  Callers who do not need the fine grain read the coarse public projection
--  (Session_State) instead.
--
--  Task-safety: a Machine is a small immutable value; a session owns one and
--  advances it single-task.
with Smtplib.Errors;
with Smtplib.Protocol.Commands;
with Smtplib.Protocol_Replies;

package Smtplib.Protocol.State_Machine is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  States
   ---------------------------------------------------------------------------

   --  The fine-grained protocol state (section 27). The connection-setup states
   --  (Init .. Connected) are driven by transport signals; the negotiation and
   --  transaction states are driven by commands and replies. A reply-awaiting
   --  state (for example Mail_Sent) also serves as the settled "command
   --  accepted" state once its reply has arrived; the Awaiting_Reply flag
   --  distinguishes the two, keeping the state set small and deterministic.
   type Protocol_State is
     (Init,                 --  disconnected, nothing done yet
      Resolving,            --  resolving the destination name
      Connecting,           --  establishing the TCP connection
      Proxy_Negotiating,    --  negotiating a CONNECT/SOCKS proxy tunnel
      Tls_Negotiating,      --  performing an (implicit) TLS handshake
      Connected,            --  transport up, awaiting the server greeting
      Greeted,              --  greeting received, must send EHLO/HELO
      Ehlo_Sent,            --  EHLO/HELO issued, awaiting capabilities
      Starttls_Requested,   --  STARTTLS issued (or acknowledged, awaiting TLS)
      Authenticating,       --  an AUTH exchange is in progress
      Ready,                --  session ready for a transaction
      Mail_Sent,            --  MAIL issued/accepted (sender established)
      Rcpt_Sent,            --  RCPT issued/accepted (recipients being added)
      Data_Command_Sent,    --  DATA issued, awaiting the 354 intermediate
      Data_Body,            --  streaming the DATA body to the wire
      Data_Awaiting_Final,  --  DATA terminator sent, awaiting the final reply
      Bdat_Sending,         --  sending BDAT chunks
      Reset_Sent,           --  RSET issued, awaiting its reply
      Quit_Sent,            --  QUIT issued, awaiting its reply
      Failed,               --  desynchronized or transport-failed; unusable
      Closed);              --  session closed; unusable

   --  The coarse public projection a caller reads when the fine grain does not
   --  matter (section 27).
   type Session_State is
     (Session_Closed,
      Session_Opening,
      Session_Negotiating,
      Session_Ready,
      Session_Transaction_Active,
      Session_Reset_Required,
      Session_Closing,
      Session_Failed);

   --  The coarse projection of a fine-grained state.
   --  @param S The fine-grained state.
   --  @return The coarse public state S projects to.
   function Project (S : Protocol_State) return Session_State
     with SPARK_Mode => On;

   ---------------------------------------------------------------------------
   --  Events
   ---------------------------------------------------------------------------

   --  What kind of thing happened.
   type Event_Category is (Command_Event, Reply_Event, Signal_Event);

   --  A transport-level signal the session raises as the connection progresses
   --  (resolution, connection, proxy, TLS) or ends, plus the client-side
   --  milestone of having finished writing the DATA body.
   type Transport_Signal is
     (Sig_Resolving,
      Sig_Connecting,
      Sig_Proxy_Done,
      Sig_Tls_Established,
      Sig_Connected,
      Sig_Data_Terminator,   --  the DATA "CRLF.CRLF" terminator has been sent
      Sig_Closed,
      Sig_Transport_Failed);

   --  A single event fed to the state machine: a command the client intends to
   --  send, a reply class received from the server, or a transport signal. The
   --  Bdat_Last field is meaningful only for a Verb_Bdat command event.
   type Client_Event (Category : Event_Category := Command_Event) is record
      case Category is
         when Command_Event =>
            Verb      : Smtplib.Protocol.Commands.Verb;
            Bdat_Last : Boolean := False;
         when Reply_Event =>
            Class : Smtplib.Protocol_Replies.Reply_Class;
         when Signal_Event =>
            Signal : Transport_Signal;
      end case;
   end record;

   --  A command-send event.
   --  @param V The verb the client intends to send.
   --  @return The corresponding event.
   function Command_Sent
     (V : Smtplib.Protocol.Commands.Verb) return Client_Event is
     (Category => Command_Event, Verb => V, Bdat_Last => False);

   --  A BDAT command-send event carrying the LAST marker.
   --  @param Last Whether this BDAT is the final chunk.
   --  @return The corresponding BDAT event.
   function Bdat_Sent (Last : Boolean) return Client_Event is
     (Category  => Command_Event,
      Verb      => Smtplib.Protocol.Commands.Verb_Bdat,
      Bdat_Last => Last);

   --  A reply-received event.
   --  @param C The class of the reply the server returned.
   --  @return The corresponding event.
   function Reply_Received
     (C : Smtplib.Protocol_Replies.Reply_Class) return Client_Event is
     (Category => Reply_Event, Class => C);

   --  A transport-signal event.
   --  @param S The signal raised.
   --  @return The corresponding event.
   function Signal_Raised (S : Transport_Signal) return Client_Event is
     (Category => Signal_Event, Signal => S);

   ---------------------------------------------------------------------------
   --  Rejection reasons
   ---------------------------------------------------------------------------

   --  Why a transition was refused. A lightweight enum (not a full Error) keeps
   --  the pure validator free of error construction; To_Error maps it.
   type Reject_Reason is
     (No_Reason,
      Not_Alive,                 --  the session is Failed or Closed
      Command_In_Wrong_State,    --  the verb is illegal from this state
      Reply_In_Wrong_State,      --  a reply arrived that this state cannot take
      Signal_In_Wrong_State,     --  a transport signal that does not apply here
      Awaiting_A_Reply,          --  another command cannot be sent yet (no V1
                                 --  pipelining)
      Mail_Before_Ready,         --  MAIL before the session is ready
      Rcpt_Before_Mail,          --  RCPT before an accepted MAIL
      Data_Without_Recipient,    --  DATA/BDAT with no accepted recipient
      Auth_In_Transaction,       --  AUTH during an active transaction
      Auth_Already_Done,         --  AUTH after a successful authentication
      Starttls_After_Auth,       --  STARTTLS after authentication
      Starttls_In_Transaction,   --  STARTTLS during a transaction
      Starttls_Already_Active,   --  STARTTLS when TLS is already active
      Desynchronized);           --  a reply with nothing outstanding

   ---------------------------------------------------------------------------
   --  The machine value
   ---------------------------------------------------------------------------

   --  The client's complete protocol position: the fine-grained state plus the
   --  orthogonal facts the state alone cannot carry.
   type Machine is private;

   --  A fresh machine in state Init.
   --  @return The initial machine.
   function Initial return Machine;

   --  The fine-grained state.
   function State (M : Machine) return Protocol_State;

   --  The coarse public projection of the current state.
   function Coarse (M : Machine) return Session_State;

   --  Whether a reply is currently outstanding (a command was sent and its
   --  reply has not yet arrived).
   function Awaiting_Reply (M : Machine) return Boolean;

   --  Whether TLS is active on the connection.
   function Tls_Active (M : Machine) return Boolean;

   --  Whether authentication has succeeded.
   function Is_Authenticated (M : Machine) return Boolean;

   --  Whether at least one recipient of the current transaction was accepted.
   function Recipient_Accepted (M : Machine) return Boolean;

   ---------------------------------------------------------------------------
   --  The central transition validator (invariant SMTP-001, GNATprove target)
   ---------------------------------------------------------------------------

   --  The decision Evaluate returns: on acceptance the exact next machine, on
   --  refusal the typed reason. It carries the whole next machine (not just the
   --  next state) so the transition is a single pure function of (M, Event).
   type Decision (Accepted : Boolean := False) is record
      case Accepted is
         when True =>
            Next : Machine;
         when False =>
            Reason : Reject_Reason;
      end case;
   end record;

   --  Decide the legal outcome of Event from machine M, purely and without any
   --  I/O. This is the single point at which an illegal transition is rejected,
   --  BEFORE the session writes anything to the wire (invariant SMTP-001).
   --  @param M The current machine.
   --  @param Event The command, reply, or signal to evaluate.
   --  @return An accepting decision carrying the next machine, or a rejection.
   function Evaluate (M : Machine; Event : Client_Event) return Decision
     with SPARK_Mode => On;

   --  Apply Event to M in place, using Evaluate. On acceptance M advances and
   --  Accepted is True; on refusal M is unchanged, Accepted is False, and Reason
   --  explains the refusal.
   --  @param M The machine, advanced in place on acceptance.
   --  @param Event The event to apply.
   --  @param Accepted Whether the transition was legal.
   --  @param Reason The refusal reason (No_Reason on acceptance).
   procedure Step
     (M        : in out Machine;
      Event    : Client_Event;
      Accepted : out Boolean;
      Reason   : out Reject_Reason);

   --  Map a rejection reason to a structured error for the result layers.
   --  @param Reason The rejection reason (not No_Reason).
   --  @return A structured protocol error describing the refused transition.
   function To_Error
     (Reason : Reject_Reason) return Smtplib.Errors.Error
     with Pre => Reason /= No_Reason;

private

   type Machine is record
      Fine           : Protocol_State := Init;
      Awaiting       : Boolean := False;  --  a reply is outstanding
      Tls            : Boolean := False;  --  TLS is active
      Authed         : Boolean := False;  --  authentication succeeded
      Greeting_Done  : Boolean := False;  --  EHLO/HELO completed at least once
      Recipient      : Boolean := False;  --  >=1 recipient accepted this txn
      Bdat_Last_Sent : Boolean := False;  --  the LAST BDAT chunk was sent
   end record;

   function Initial return Machine is (others => <>);
   function State (M : Machine) return Protocol_State is (M.Fine);
   function Coarse (M : Machine) return Session_State is (Project (M.Fine));
   function Awaiting_Reply (M : Machine) return Boolean is (M.Awaiting);
   function Tls_Active (M : Machine) return Boolean is (M.Tls);
   function Is_Authenticated (M : Machine) return Boolean is (M.Authed);
   function Recipient_Accepted (M : Machine) return Boolean is (M.Recipient);

end Smtplib.Protocol.State_Machine;
