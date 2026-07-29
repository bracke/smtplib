with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib.Protocol.Commands;
with Smtplib.Protocol.State_Machine;
with Smtplib.Protocol_Replies;

package body State_Machine_Tests is

   package SM renames Smtplib.Protocol.State_Machine;
   package Cmd renames Smtplib.Protocol.Commands;
   package R renames Smtplib.Protocol_Replies;

   use type SM.Protocol_State;
   use type SM.Session_State;
   use type SM.Reject_Reason;

   --  Shorthands for events.
   function Sig (S : SM.Transport_Signal) return SM.Client_Event is
     (SM.Signal_Raised (S));
   function Cmd_Ev (V : Cmd.Verb) return SM.Client_Event is
     (SM.Command_Sent (V));
   function Rep (C : R.Reply_Class) return SM.Client_Event is
     (SM.Reply_Received (C));

   Good     : constant R.Reply_Class := R.Positive_Completion;
   Go_Ahead : constant R.Reply_Class := R.Positive_Intermediate;
   Perm_No  : constant R.Reply_Class := R.Permanent_Negative;

   ---------------------------------------------------------------------------
   --  Assertion helpers
   ---------------------------------------------------------------------------

   --  Apply Event and assert it was accepted, advancing M.
   procedure Advance (M : in out SM.Machine; Event : SM.Client_Event) is
      Accepted : Boolean;
      Reason   : SM.Reject_Reason;
   begin
      SM.Step (M, Event, Accepted, Reason);
      Assert (Accepted,
              "expected a legal transition but was rejected: "
              & SM.Reject_Reason'Image (Reason));
   end Advance;

   --  Assert Event is rejected with Expected, and that Step leaves M unchanged
   --  (nothing is "written": the state does not move).
   procedure Reject
     (M        : SM.Machine;
      Event    : SM.Client_Event;
      Expected : SM.Reject_Reason)
   is
      Copy     : SM.Machine := M;
      Accepted : Boolean;
      Reason   : SM.Reject_Reason;
      Before   : constant SM.Protocol_State := SM.State (M);
   begin
      SM.Step (Copy, Event, Accepted, Reason);
      Assert (not Accepted, "expected rejection, was accepted");
      Assert (Reason = Expected,
              "wrong reason: got " & SM.Reject_Reason'Image (Reason)
              & " expected " & SM.Reject_Reason'Image (Expected));
      Assert (SM.State (Copy) = Before, "rejected transition changed the state");
   end Reject;

   ---------------------------------------------------------------------------
   --  Path builders
   ---------------------------------------------------------------------------

   function At_Ready return SM.Machine is
      M : SM.Machine := SM.Initial;
   begin
      Advance (M, Sig (SM.Sig_Resolving));
      Advance (M, Sig (SM.Sig_Connecting));
      Advance (M, Sig (SM.Sig_Connected));
      Advance (M, Rep (Good));           --  greeting -> Greeted
      Advance (M, Cmd_Ev (Cmd.Verb_Ehlo));
      Advance (M, Rep (Good));           --  -> Ready
      return M;
   end At_Ready;

   --  Reach Rcpt_Sent with one accepted recipient (ready for DATA/BDAT).
   function At_Recipient return SM.Machine is
      M : SM.Machine := At_Ready;
   begin
      Advance (M, Cmd_Ev (Cmd.Verb_Mail));
      Advance (M, Rep (Good));           --  sender accepted
      Advance (M, Cmd_Ev (Cmd.Verb_Rcpt));
      Advance (M, Rep (Good));           --  recipient accepted
      return M;
   end At_Recipient;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-001: the full happy-path DATA transaction.
   ---------------------------------------------------------------------------

   procedure Test_Happy_Path (T : in out Fixture) is
      pragma Unreferenced (T);
      M : SM.Machine := At_Recipient;
   begin
      Assert (SM.Coarse (M) = SM.Session_Transaction_Active,
              "coarse: transaction active");
      Advance (M, Cmd_Ev (Cmd.Verb_Data));
      Assert (SM.State (M) = SM.Data_Command_Sent, "DATA command sent");
      Advance (M, Rep (Go_Ahead));       --  354
      Assert (SM.State (M) = SM.Data_Body, "streaming the body");
      Advance (M, Sig (SM.Sig_Data_Terminator));
      Assert (SM.State (M) = SM.Data_Awaiting_Final, "awaiting final");
      Advance (M, Rep (Good));           --  final 250
      Assert (SM.State (M) = SM.Ready, "back to ready");
      Assert (not SM.Recipient_Accepted (M), "recipient count cleared");
   end Test_Happy_Path;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-002: MAIL before ready, RCPT before MAIL, DATA without RCPT.
   ---------------------------------------------------------------------------

   procedure Test_Sequencing (T : in out Fixture) is
      pragma Unreferenced (T);
      Fresh : constant SM.Machine := SM.Initial;
      Ready : constant SM.Machine := At_Ready;
   begin
      --  MAIL before the greeting completed.
      Reject (Fresh, Cmd_Ev (Cmd.Verb_Mail), SM.Mail_Before_Ready);
      --  RCPT before an accepted MAIL.
      Reject (Ready, Cmd_Ev (Cmd.Verb_Rcpt), SM.Rcpt_Before_Mail);
      --  DATA with no recipient at all.
      Reject (Ready, Cmd_Ev (Cmd.Verb_Data), SM.Data_Without_Recipient);
   end Test_Sequencing;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-003: no pipelining -- a command while awaiting a reply.
   ---------------------------------------------------------------------------

   procedure Test_No_Pipelining (T : in out Fixture) is
      pragma Unreferenced (T);
      M : SM.Machine := At_Ready;
   begin
      Advance (M, Cmd_Ev (Cmd.Verb_Mail));   --  now awaiting the MAIL reply
      Assert (SM.Awaiting_Reply (M), "awaiting the MAIL reply");
      Reject (M, Cmd_Ev (Cmd.Verb_Rcpt), SM.Awaiting_A_Reply);
   end Test_No_Pipelining;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-004: DATA after every recipient was rejected.
   ---------------------------------------------------------------------------

   procedure Test_All_Recipients_Rejected (T : in out Fixture) is
      pragma Unreferenced (T);
      M : SM.Machine := At_Ready;
   begin
      Advance (M, Cmd_Ev (Cmd.Verb_Mail));
      Advance (M, Rep (Good));
      Advance (M, Cmd_Ev (Cmd.Verb_Rcpt));
      Advance (M, Rep (Perm_No));            --  recipient rejected
      Assert (SM.State (M) = SM.Rcpt_Sent and then not SM.Recipient_Accepted (M),
              "recipient rejected, transaction still open");
      Reject (M, Cmd_Ev (Cmd.Verb_Data), SM.Data_Without_Recipient);
      --  A later accepted recipient then permits DATA.
      Advance (M, Cmd_Ev (Cmd.Verb_Rcpt));
      Advance (M, Rep (Good));
      Advance (M, Cmd_Ev (Cmd.Verb_Data));
      Assert (SM.State (M) = SM.Data_Command_Sent, "DATA now allowed");
   end Test_All_Recipients_Rejected;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-005: AUTH and STARTTLS placement rules.
   ---------------------------------------------------------------------------

   procedure Test_Auth_Starttls (T : in out Fixture) is
      pragma Unreferenced (T);
      In_Txn : SM.Machine := At_Ready;
   begin
      Advance (In_Txn, Cmd_Ev (Cmd.Verb_Mail));
      Advance (In_Txn, Rep (Good));          --  in a transaction now
      Reject (In_Txn, Cmd_Ev (Cmd.Verb_Auth), SM.Auth_In_Transaction);
      Reject (In_Txn, Cmd_Ev (Cmd.Verb_Starttls), SM.Starttls_In_Transaction);

      declare
         Authed : SM.Machine := At_Ready;
      begin
         Advance (Authed, Cmd_Ev (Cmd.Verb_Auth));
         Advance (Authed, Rep (Good));       --  235 authenticated
         Assert (SM.Is_Authenticated (Authed), "authenticated");
         Reject (Authed, Cmd_Ev (Cmd.Verb_Auth), SM.Auth_Already_Done);
         Reject (Authed, Cmd_Ev (Cmd.Verb_Starttls), SM.Starttls_After_Auth);
      end;
   end Test_Auth_Starttls;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-006: STARTTLS upgrade cycle sets TLS and re-greets.
   ---------------------------------------------------------------------------

   procedure Test_Starttls_Cycle (T : in out Fixture) is
      pragma Unreferenced (T);
      M : SM.Machine := At_Ready;
   begin
      Advance (M, Cmd_Ev (Cmd.Verb_Starttls));
      Advance (M, Rep (Good));               --  220 go ahead
      Assert (SM.State (M) = SM.Starttls_Requested and then
              not SM.Awaiting_Reply (M), "acknowledged, awaiting handshake");
      Advance (M, Sig (SM.Sig_Tls_Established));
      Assert (SM.Tls_Active (M) and then SM.State (M) = SM.Greeted,
              "TLS active, back to greeted for a fresh EHLO");
      Advance (M, Cmd_Ev (Cmd.Verb_Ehlo));
      Advance (M, Rep (Good));
      Assert (SM.State (M) = SM.Ready, "ready after post-TLS EHLO");
      Reject (M, Cmd_Ev (Cmd.Verb_Starttls), SM.Starttls_Already_Active);
   end Test_Starttls_Cycle;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-007: the BDAT transaction, chunk then LAST.
   ---------------------------------------------------------------------------

   procedure Test_Bdat_Path (T : in out Fixture) is
      pragma Unreferenced (T);
      M : SM.Machine := At_Recipient;
   begin
      Advance (M, SM.Bdat_Sent (Last => False));
      Assert (SM.State (M) = SM.Bdat_Sending, "sending BDAT");
      Advance (M, Rep (Good));               --  chunk accepted
      Assert (SM.State (M) = SM.Bdat_Sending and then not SM.Awaiting_Reply (M),
              "more chunks may follow");
      Advance (M, SM.Bdat_Sent (Last => True));
      Advance (M, Rep (Good));               --  LAST accepted
      Assert (SM.State (M) = SM.Ready, "transaction complete after LAST");
   end Test_Bdat_Path;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-008: desynchronization and no reuse of a dead session.
   ---------------------------------------------------------------------------

   procedure Test_Desync (T : in out Fixture) is
      pragma Unreferenced (T);
      M : SM.Machine := At_Ready;
   begin
      --  An unsolicited reply in Ready (nothing outstanding) desynchronizes.
      Reject (M, Rep (Good), SM.Desynchronized);
      --  A transport failure kills the session; nothing may be sent after.
      Advance (M, Sig (SM.Sig_Transport_Failed));
      Assert (SM.State (M) = SM.Failed and then SM.Coarse (M) = SM.Session_Failed,
              "session failed");
      Reject (M, Cmd_Ev (Cmd.Verb_Quit), SM.Not_Alive);
      Reject (M, Cmd_Ev (Cmd.Verb_Mail), SM.Not_Alive);
   end Test_Desync;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-009: QUIT closes; RSET returns to ready.
   ---------------------------------------------------------------------------

   procedure Test_Quit_And_Reset (T : in out Fixture) is
      pragma Unreferenced (T);
      M : SM.Machine := At_Recipient;
   begin
      --  RSET mid-transaction returns to ready and clears recipients.
      Advance (M, Cmd_Ev (Cmd.Verb_Rset));
      Assert (SM.State (M) = SM.Reset_Sent and then
              SM.Coarse (M) = SM.Session_Reset_Required, "reset pending");
      Advance (M, Rep (Good));
      Assert (SM.State (M) = SM.Ready and then not SM.Recipient_Accepted (M),
              "ready again after reset");
      --  QUIT closes the session.
      Advance (M, Cmd_Ev (Cmd.Verb_Quit));
      Assert (SM.Coarse (M) = SM.Session_Closing, "closing");
      Advance (M, Rep (Good));
      Assert (SM.State (M) = SM.Closed, "closed");
   end Test_Quit_And_Reset;

   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test (Caller.Create
        ("SMTP-STATE-001: happy-path DATA transaction", Test_Happy_Path'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-STATE-002: command sequencing rejections",
         Test_Sequencing'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-STATE-003: no pipelining while awaiting a reply",
         Test_No_Pipelining'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-STATE-004: DATA after all recipients rejected",
         Test_All_Recipients_Rejected'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-STATE-005: AUTH/STARTTLS placement rules",
         Test_Auth_Starttls'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-STATE-006: STARTTLS upgrade cycle", Test_Starttls_Cycle'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-STATE-007: BDAT transaction path", Test_Bdat_Path'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-STATE-008: desync and no reuse of a dead session",
         Test_Desync'Access));
      Suite.Add_Test (Caller.Create
        ("SMTP-STATE-009: QUIT and RSET", Test_Quit_And_Reset'Access));
   end Add_Tests;

end State_Machine_Tests;
