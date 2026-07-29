--  Smtplib.Transactions -- body of the SMTP transaction engine.

with Smtplib.Limits;
with Smtplib.Network.Connections;
with Smtplib.Protocol;
with Smtplib.Protocol.Bdat;
with Smtplib.Protocol.Commands;
with Smtplib.Protocol.Data;
with Smtplib.Protocol.State_Machine;

package body Smtplib.Transactions is

   use type PR.Reply_Class;

   package Conns renames Smtplib.Network.Connections;
   package Prot renames Smtplib.Protocol;
   package Cmd renames Smtplib.Protocol.Commands;
   package Bdat renames Smtplib.Protocol.Bdat;
   package Data_X renames Smtplib.Protocol.Data;
   package SM renames Smtplib.Protocol.State_Machine;

   use type Conns.Write_Status;
   use type Conns.Connection_Reference;
   use type SM.Session_State;
   use type PR.Parse_Status;
   use type Env.Return_Content_Option;
   use type Message_Sources.Open_Outcome;
   use type Smtplib.Limits.Limit_Value;

   ---------------------------------------------------------------------------
   --  Errors
   ---------------------------------------------------------------------------

   function Prep_Error
     (Kind : Errors.Error_Kind; Key : String) return Errors.Error is
     (Errors.Make (Kind, Errors.Smtp_Protocol_Domain, Errors.Preparation_Phase,
                   Key));

   ---------------------------------------------------------------------------
   --  Extension parameters
   ---------------------------------------------------------------------------

   function Make_Extension_Parameter
     (Keyword         : String;
      Location        : Parameter_Location;
      Value           : String := "";
      Has_Value       : Boolean := False;
      Requires        : Caps.Capability_Keyword := Caps.Cap_Size;
      Has_Requirement : Boolean := False) return Extension_Parameter is
     (Keyword         => Param_Name_Text.Of_String (Keyword),
      Value           => Param_Value_Text.Of_String (Value),
      Has_Value       => Has_Value,
      Location        => Location,
      Requires        => Requires,
      Has_Requirement => Has_Requirement);

   function Append
     (List : Extension_Parameter_List;
      Item : Extension_Parameter) return Extension_Parameter_List is
   begin
      if List.Count = Max_Extension_Parameters then
         return List;
      end if;
      return R : Extension_Parameter_List := List do
         R.Count := List.Count + 1;
         R.Items (R.Count) := Item;
      end return;
   end Append;

   --  Whether a parameter keyword/value is free of control characters and space.
   function Clean_Token (S : String) return Boolean is
   begin
      for C of S loop
         if C = ASCII.CR or else C = ASCII.LF or else C = ASCII.NUL
           or else C = ' '
         then
            return False;
         end if;
      end loop;
      return True;
   end Clean_Token;

   ---------------------------------------------------------------------------
   --  Parameter-string building (bounded)
   ---------------------------------------------------------------------------

   Max_Param_Line : constant := 512;

   type Param_Builder is record
      Len : Natural := 0;
      Buf : String (1 .. Max_Param_Line) := [others => ' '];
   end record;

   procedure Add_Token (B : in out Param_Builder; Token : String) is
      Sep : constant Natural := (if B.Len > 0 then 1 else 0);
   begin
      if Token'Length = 0 then
         return;
      end if;
      if B.Len + Sep + Token'Length > Max_Param_Line then
         return;   --  bounded: drop rather than grow (never reached in practice)
      end if;
      if Sep = 1 then
         B.Len := B.Len + 1;
         B.Buf (B.Len) := ' ';
      end if;
      B.Buf (B.Len + 1 .. B.Len + Token'Length) := Token;
      B.Len := B.Len + Token'Length;
   end Add_Token;

   function Image (B : Param_Builder) return String is (B.Buf (1 .. B.Len));

   --  The decimal image of a count, no leading space.
   function Dec (Value : Octet_Count) return String is
     (Prot.Decimal (Value));

   ---------------------------------------------------------------------------
   --  Preparation (section 29)
   ---------------------------------------------------------------------------

   function Prepare
     (Capabilities : Caps.Capability_Set;
      Recipients   : Env.Envelope;
      Plan         : Ser.Serialization_Plan;
      Policy       : Transaction_Policy := Default_Policy) return Prepare_Outcome
   is
      N     : constant Natural := Env.Recipient_Count (Recipients);
      Notes : Results.Warning_List := Results.No_Warnings;
      P     : Prepared_Transaction;

      Size_Est  : constant Size_Estimate := Ser.Serialized_Size (Plan);
      Env_Opts  : constant Env.Envelope_Options := Env.Options (Recipients);

      function Fail (E : Errors.Error) return Prepare_Outcome is
        (Ok => False, Notes => Notes, The_Error => E);

      --  Whether any DSN option is requested anywhere in the envelope.
      function Dsn_Requested return Boolean is
      begin
         if Env_Opts.Return_Content /= Env.Return_Unspecified
           or else Env.Is_Present (Env_Opts.Envid)
         then
            return True;
         end if;
         for I in 1 .. N loop
            declare
               RO : constant Env.Recipient_Options :=
                 Env.Options (Env.Recipient (Recipients, I));
            begin
               if not Env.Is_Unspecified (RO.Notify)
                 or else Env.Is_Present (RO.Orcpt)
               then
                  return True;
               end if;
            end;
         end loop;
         return False;
      end Dsn_Requested;

   begin
      P.Gen := Caps.Generation (Capabilities);
      P.Rcpt_Total := N;
      P.Recip_Policy := Policy.Recipients;
      P.Line_Endings := Policy.Line_Endings;
      P.Chunk_Size := Policy.Bdat_Chunk_Size;
      P.Pipelining := Caps.Supports (Capabilities, Caps.Cap_Pipelining);
      P.Retry_Ok := Ser.Is_Repeatable (Plan);

      --  An envelope must have at least one recipient.
      if N = 0 then
         return Fail
           (Prep_Error (Errors.Invalid_Input, "smtplib.transaction.no-recipient"));
      end if;

      --  SMTPUTF8.
      if Ser.Requires_Smtputf8 (Plan) then
         if not Caps.Supports (Capabilities, Caps.Cap_Smtputf8) then
            return Fail
              (Prep_Error (Errors.Not_Supported,
                           "smtplib.transaction.smtputf8-unsupported"));
         end if;
         P.Utf8 := True;
      end if;

      --  Body transport class -> DATA or BDAT (invariant TXN-005).
      if Ser.Requires_Binarymime (Plan) then
         if Policy.Use_Chunking
           and then Caps.Supports (Capabilities, Caps.Cap_Binarymime)
           and then Caps.Supports (Capabilities, Caps.Cap_Chunking)
         then
            P.Body_Enc := Body_Binarymime;
            P.The_Framing := Framing_Bdat;
         else
            return Fail
              (Prep_Error (Errors.Not_Supported,
                           "smtplib.transaction.binarymime-unsupported"));
         end if;
      elsif Ser.Requires_8bitmime (Plan) then
         if Caps.Supports (Capabilities, Caps.Cap_8bitmime) then
            P.Body_Enc := Body_8bitmime;
            P.The_Framing := Framing_Data;
         else
            return Fail
              (Prep_Error (Errors.Not_Supported,
                           "smtplib.transaction.8bitmime-unsupported"));
         end if;
      else
         P.Body_Enc := Body_Unspecified;
         P.The_Framing := Framing_Data;
      end if;

      --  SIZE: enforce an advertised limit, and announce when known.
      if Has_Value (Size_Est) then
         if Caps.Has_Size_Limit (Capabilities)
           and then Size_Est.Value > Caps.Size_Limit (Capabilities)
         then
            return Fail
              (Prep_Error (Errors.Limit_Exceeded,
                           "smtplib.transaction.message-too-large"));
         end if;
         if Policy.Announce_Size
           and then Caps.Supports (Capabilities, Caps.Cap_Size)
         then
            P.Size_Set := True;
            P.Size_Value := Size_Est.Value;
         end if;
      elsif Policy.Announce_Size
        and then Caps.Supports (Capabilities, Caps.Cap_Size)
      then
         Notes := Results.Append
           (Notes, Results.Make_Warning (Results.Exact_Size_Unavailable));
      end if;

      --  REQUIRETLS.
      if Policy.Require_Tls then
         if Caps.Supports (Capabilities, Caps.Cap_Requiretls) then
            P.Tls_Required := True;
         else
            return Fail
              (Prep_Error (Errors.Not_Supported,
                           "smtplib.transaction.requiretls-unsupported"));
         end if;
      end if;

      --  DSN.
      if Dsn_Requested then
         if Caps.Supports (Capabilities, Caps.Cap_Dsn) then
            P.Dsn := True;
         elsif Policy.On_Missing_Dsn = Fail_On_Missing_Dsn then
            return Fail
              (Prep_Error (Errors.Not_Supported,
                           "smtplib.transaction.dsn-unsupported"));
         else
            Notes := Results.Append
              (Notes, Results.Make_Warning (Results.Dsn_Options_Omitted));
         end if;
      end if;

      --  Extension parameters: central validation (syntax + required capability).
      for I in 1 .. Policy.Extensions.Count loop
         declare
            EP : Extension_Parameter renames Policy.Extensions.Items (I);
         begin
            if not Clean_Token (Param_Name_Text.To_String (EP.Keyword))
              or else (EP.Has_Value
                       and then not Clean_Token
                         (Param_Value_Text.To_String (EP.Value)))
            then
               return Fail
                 (Prep_Error (Errors.Invalid_Input,
                              "smtplib.transaction.extension-parameter-syntax"));
            end if;
            if EP.Has_Requirement
              and then not Caps.Supports (Capabilities, EP.Requires)
            then
               return Fail
                 (Prep_Error (Errors.Not_Supported,
                              "smtplib.transaction.extension-unsupported"));
            end if;
            if EP.Location = On_Rcpt_To then
               P.Rcpt_Ext := Append (P.Rcpt_Ext, EP);
            end if;
         end;
      end loop;

      --  Render the MAIL FROM parameters.
      declare
         B : Param_Builder;
      begin
         if P.Size_Set then
            Add_Token (B, "SIZE=" & Dec (P.Size_Value));
         end if;
         case P.Body_Enc is
            when Body_Unspecified => null;
            when Body_7bit        => Add_Token (B, "BODY=7BIT");
            when Body_8bitmime    => Add_Token (B, "BODY=8BITMIME");
            when Body_Binarymime  => Add_Token (B, "BODY=BINARYMIME");
         end case;
         if P.Utf8 then
            Add_Token (B, "SMTPUTF8");
         end if;
         if P.Dsn then
            case Env_Opts.Return_Content is
               when Env.Return_Unspecified => null;
               when Env.Return_Headers     => Add_Token (B, "RET=HDRS");
               when Env.Return_Full        => Add_Token (B, "RET=FULL");
            end case;
            if Env.Is_Present (Env_Opts.Envid) then
               Add_Token (B, "ENVID=" & Env.To_Xtext (Env_Opts.Envid));
            end if;
         end if;
         if P.Tls_Required then
            Add_Token (B, "REQUIRETLS");
         end if;
         for I in 1 .. Policy.Extensions.Count loop
            declare
               EP : Extension_Parameter renames Policy.Extensions.Items (I);
            begin
               if EP.Location = On_Mail_From then
                  if EP.Has_Value then
                     Add_Token
                       (B, Param_Name_Text.To_String (EP.Keyword) & "="
                        & Param_Value_Text.To_String (EP.Value));
                  else
                     Add_Token (B, Param_Name_Text.To_String (EP.Keyword));
                  end if;
               end if;
            end;
         end loop;
         P.Mail_Params := Mail_Param_Text.Of_String (Image (B));
      end;

      return (Ok => True, Notes => Notes, The_Value => P);
   end Prepare;

   ---------------------------------------------------------------------------
   --  Per-recipient RCPT parameters
   ---------------------------------------------------------------------------

   function Recipient_Parameters
     (P          : Prepared_Transaction;
      Recipients : Env.Envelope;
      Index      : Positive) return String
   is
      B  : Param_Builder;
      RO : constant Env.Recipient_Options :=
        Env.Options (Env.Recipient (Recipients, Index));
   begin
      if P.Dsn then
         if not Env.Is_Unspecified (RO.Notify) then
            Add_Token (B, "NOTIFY=" & Env.To_Parameter (RO.Notify));
         end if;
         if Env.Is_Present (RO.Orcpt) then
            Add_Token (B, "ORCPT=" & Env.To_Xtext (RO.Orcpt));
         end if;
      end if;
      for I in 1 .. P.Rcpt_Ext.Count loop
         declare
            EP : Extension_Parameter renames P.Rcpt_Ext.Items (I);
         begin
            if EP.Has_Value then
               Add_Token
                 (B, Param_Name_Text.To_String (EP.Keyword) & "="
                  & Param_Value_Text.To_String (EP.Value));
            else
               Add_Token (B, Param_Name_Text.To_String (EP.Keyword));
            end if;
         end;
      end loop;
      return Image (B);
   end Recipient_Parameters;

   ---------------------------------------------------------------------------
   --  Delivery-confidence classification (section 35) -- RETRY-SAFETY CRITICAL
   ---------------------------------------------------------------------------

   --  The observed event that ends the content phase.
   type Delivery_Event is
     (Ev_Positive_Final,   --  a 2xx final reply arrived
      Ev_Negative_Final,   --  a 4xx / 5xx final reply arrived (definite reject)
      Ev_Connection_Lost,  --  the connection closed / a write failed
      Ev_Timed_Out,        --  a read deadline was reached
      Ev_Cancelled,        --  cancellation was requested / a sink write failed
      Ev_Malformed);       --  the final reply could not be parsed

   --  Classify the delivery outcome from the terminator boundary and the event
   --  (invariant TXN-004: an uncertain acceptance stays Unknown -- it is NEVER
   --  upgraded to Accepted or downgraded to Not_Accepted). Before the terminator
   --  ("CRLF.CRLF" / final "BDAT n LAST") is fully written, any failure is safe:
   --  the server never committed, so it is definitely Not_Accepted (transient,
   --  i.e. retry-eligible). After the terminator is fully written but before a
   --  positive final reply is seen, a lost/timed-out/ambiguous outcome is
   --  Unknown: the message MAY have been accepted. A positive final reply is
   --  definitely Accepted; a negative final reply is a definite rejection.
   function Classify_Delivery
     (Terminator_Written : Boolean;
      Event              : Delivery_Event;
      Reply_Cls          : PR.Reply_Class) return Delivery_Outcome is
     (case Event is
         when Ev_Positive_Final =>
            Outcome_Accepted,
         when Ev_Negative_Final =>
           (if Reply_Cls = PR.Permanent_Negative
            then Outcome_Not_Accepted_Permanent
            else Outcome_Not_Accepted_Transient),
         when Ev_Connection_Lost | Ev_Timed_Out
            | Ev_Cancelled | Ev_Malformed =>
           (if Terminator_Written
            then Outcome_Unknown                   --  MAY be accepted: uncertain
            else Outcome_Not_Accepted_Transient)); --  server never committed: safe

   ---------------------------------------------------------------------------
   --  Wire helpers
   ---------------------------------------------------------------------------

   --  The definite outcome of reading one reply.
   type Read_Result is
     (Read_Complete, Read_Malformed, Read_Closed, Read_Timeout, Read_Cancel);

   --  A reply reader with a persistent carry buffer, so replies that a single
   --  read delivered together (pipelined) are still parsed one at a time and no
   --  octet of a later reply is dropped.
   type Reply_Reader is record
      Carry     : Octet_Array (1 .. 4_096) := [others => 0];
      Carry_Len : Natural := 0;
      Closed    : Boolean := False;
   end record;

   procedure Next_Reply
     (Reader : in out Reply_Reader;
      Conn   : in out Conns.Connection'Class;
      Limits : Smtplib.Limits.Resource_Limits;
      Mode   : PR.Parse_Mode;
      Phase  : Errors.Operation_Phase;
      Reply  : out PR.Reply;
      Result : out Read_Result)
   is
      Parser   : PR.Reply_Parser := PR.New_Parser (Limits, Mode, Phase);
      Buf      : Octet_Array (1 .. 1_024);
      Last     : Natural;
      RS       : Conns.Read_Status;
      Consumed : Natural;
   begin
      loop
         if Reader.Carry_Len > 0 and then PR.Status (Parser) = PR.Incomplete then
            PR.Feed (Parser, Reader.Carry (1 .. Reader.Carry_Len), Consumed);
            if Consumed > 0 then
               Reader.Carry (1 .. Reader.Carry_Len - Consumed) :=
                 Reader.Carry (Consumed + 1 .. Reader.Carry_Len);
               Reader.Carry_Len := Reader.Carry_Len - Consumed;
            end if;
         end if;

         exit when PR.Status (Parser) /= PR.Incomplete;

         if Reader.Closed then
            PR.Notify_Closed (Parser);
            exit;
         end if;

         Conn.Read (Buf, Last, RS);
         case RS is
            when Conns.Received =>
               declare
                  Room : constant Natural := Reader.Carry'Last - Reader.Carry_Len;
                  Take : constant Natural := Natural'Min (Last, Room);
               begin
                  if Take > 0 then
                     Reader.Carry
                       (Reader.Carry_Len + 1 .. Reader.Carry_Len + Take) :=
                       Buf (Buf'First .. Buf'First + Take - 1);
                     Reader.Carry_Len := Reader.Carry_Len + Take;
                  end if;
               end;
            when Conns.End_Of_Stream | Conns.Read_Failed =>
               Reader.Closed := True;
               PR.Notify_Closed (Parser);
               exit;
            when Conns.Read_Timed_Out =>
               Result := Read_Timeout;
               return;
            when Conns.Read_Cancelled =>
               Result := Read_Cancel;
               return;
         end case;
      end loop;

      case PR.Status (Parser) is
         when PR.Complete =>
            Reply  := PR.Current_Reply (Parser);
            Result := Read_Complete;
         when PR.Failed =>
            Result :=
              (if PR.Is_Incomplete (Parser) then Read_Closed else Read_Malformed);
         when PR.Incomplete =>
            Result := Read_Closed;
      end case;
   end Next_Reply;

   --  A sink that writes octets straight to a connection.
   type Conn_Sink is new Prot.Octet_Sink with record
      Conn   : Conns.Connection_Reference;
      Failed : Boolean := False;
   end record;

   overriding procedure Put
     (Sink : in out Conn_Sink; Data : Octet_Array; Ok : out Boolean)
   is
      WR : Conns.Write_Result;
   begin
      if Sink.Failed or else Sink.Conn = null then
         Ok := False;
         return;
      end if;
      Sink.Conn.Write_All (Data, WR);
      Ok := WR.Status = Conns.Fully_Written;
      if not Ok then
         Sink.Failed := True;
      end if;
   end Put;

   --  A synchronized machine positioned in Ready (a transaction may begin).
   function Ready_Machine return SM.Machine is
      M        : SM.Machine := SM.Initial;
      Accepted : Boolean;
      Reason   : SM.Reject_Reason;
      procedure Do_Step (Ev : SM.Client_Event) is
      begin
         SM.Step (M, Ev, Accepted, Reason);
         pragma Assert (Accepted);
      end Do_Step;
   begin
      Do_Step (SM.Signal_Raised (SM.Sig_Resolving));
      Do_Step (SM.Signal_Raised (SM.Sig_Connecting));
      Do_Step (SM.Signal_Raised (SM.Sig_Connected));
      Do_Step (SM.Reply_Received (PR.Positive_Completion));  --  greeting
      Do_Step (SM.Command_Sent (Cmd.Verb_Ehlo));
      Do_Step (SM.Reply_Received (PR.Positive_Completion));  --  EHLO
      return M;
   end Ready_Machine;

   ---------------------------------------------------------------------------
   --  Execution (sections 30-35)
   ---------------------------------------------------------------------------

   procedure Execute
     (Session   : in out Sessions.Session;
      Prepared  : Prepared_Transaction;
      Recipients : Env.Envelope;
      Source    : in out Message_Sources.Content_Source'Class;
      Context   : Clocks.Operation_Context;
      Result    : out Transaction_Result)
   is
      N      : constant Natural := Env.Recipient_Count (Recipients);
      Limits : constant Smtplib.Limits.Resource_Limits := Context.Limits;
      Mode   : constant PR.Parse_Mode := PR.Strict;

      Res    : Transaction_Result;
      Mach   : SM.Machine;
      Reader : Reply_Reader;
      Conn   : Conns.Connection_Reference;

      --  The ordered command ledger (invariant SMTP-002): entry 1 is MAIL FROM,
      --  entries 2 .. N+1 are the RCPT TO commands in envelope order.
      type Ledger_Kind is (L_Mail, L_Rcpt);
      type Ledger_Entry is record
         Kind    : Ledger_Kind := L_Mail;
         Rcpt    : Natural := 0;       --  recipient index for L_Rcpt
         Settled : Boolean := False;   --  a reply was matched to this command
         Lost    : Boolean := False;   --  the reply could not be obtained
         Cls     : PR.Reply_Class := PR.Nonstandard;
         Code    : Natural := 0;
         Has_Enh : Boolean := False;
         EC, ES, ED : Natural := 0;
      end record;
      Ledger : array (1 .. N + 1) of Ledger_Entry;
      Broken : Boolean := False;   --  a read failed mid-batch; stop reading

      procedure Hard_Fail
        (E : Errors.Error; Conf : Delivery_Outcome; Reconnect : Boolean) is
      begin
         Res.Ok := False;
         Res.Err := E;
         Res.Conf := Conf;
         Res.Reconnect := Reconnect;
      end Hard_Fail;

      --  Record a settled reply onto a ledger entry.
      procedure Settle (E : Positive; Reply : PR.Reply) is
      begin
         Ledger (E).Settled := True;
         Ledger (E).Cls := PR.Class (Reply);
         Ledger (E).Code := PR.Code (Reply);
         if PR.Has_Enhanced_Status (Reply) then
            declare
               St : constant PR.Enhanced_Status := PR.Enhanced_Status_Of (Reply);
            begin
               Ledger (E).Has_Enh := True;
               Ledger (E).EC := PR.Status_Class (St);
               Ledger (E).ES := PR.Status_Subject (St);
               Ledger (E).ED := PR.Status_Detail (St);
            end;
         end if;
      end Settle;

      --  Build the MAIL / RCPT command for a ledger entry.
      function Command_Of (E : Positive) return Cmd.Command is
      begin
         if Ledger (E).Kind = L_Mail then
            return Cmd.Mail
              (Env.Reverse_Path (Recipients), Mail_Parameters (Prepared));
         else
            return Cmd.Rcpt
              (Env.Path (Env.Recipient (Recipients, Ledger (E).Rcpt)),
               Recipient_Parameters (Prepared, Recipients, Ledger (E).Rcpt));
         end if;
      end Command_Of;

      --  Write one command's octets to the connection.
      function Write_Command (C : Cmd.Command) return Boolean is
         WR : Conns.Write_Result;
      begin
         if not Cmd.Is_Valid (C) then
            return False;
         end if;
         Conn.Write_All (Cmd.Wire (C), WR);
         return WR.Status = Conns.Fully_Written;
      end Write_Command;

      --  Advance the gate machine, asserting the transition is legal.
      procedure Force (Ev : SM.Client_Event) is
         Accepted : Boolean;
         Reason   : SM.Reject_Reason;
      begin
         SM.Step (Mach, Ev, Accepted, Reason);
         pragma Assert (Accepted);
      end Force;

      Write_Failed : Boolean := False;

      --  Issue one MAIL/RCPT command C for ledger entry E in a pipeline: gate it
      --  (SMTP-001), write it, then advance the gate machine OPTIMISTICALLY (as
      --  if it were accepted) so the next pipelined command's legality can be
      --  checked. The real reply is reconciled later through the ledger.
      procedure Issue_Pipelined (E : Positive; C : Cmd.Command) is
         Verb : constant Cmd.Verb :=
           (if Ledger (E).Kind = L_Mail then Cmd.Verb_Mail else Cmd.Verb_Rcpt);
         Dec  : constant SM.Decision :=
           SM.Evaluate (Mach, SM.Command_Sent (Verb));
      begin
         pragma Assert (Dec.Accepted);   --  legal by construction in a pipeline
         if not Write_Command (C) then
            Write_Failed := True;
            return;
         end if;
         Force (SM.Command_Sent (Verb));
         Force (SM.Reply_Received (PR.Positive_Completion));  --  optimistic settle
      end Issue_Pipelined;

      function Clamp_Limit (V : Smtplib.Limits.Limit_Value) return Natural is
        (if V >= Smtplib.Limits.Limit_Value (Natural'Last) then Natural'Last
         else Natural (V));

      Max_Cmds  : constant Natural :=
        Clamp_Limit (Limits.Max_Pipelined_Commands);
      Max_Bytes : constant Natural :=
        Clamp_Limit (Limits.Max_Pipelined_Command_Bytes);

      --  Read replies for ledger entries First .. Last, positionally and in
      --  order. The first read that does not complete stops the loop, leaving
      --  every later entry unsettled (earlier outcomes preserved) -- SMTP-002.
      procedure Collect_Replies (First, Last : Positive) is
         Reply : PR.Reply;
         RR    : Read_Result;
      begin
         for E in First .. Last loop
            Next_Reply
              (Reader, Conn.all, Limits, Mode,
               (if Ledger (E).Kind = L_Mail
                then Errors.Sender_Phase else Errors.Recipient_Phase),
               Reply, RR);
            if RR = Read_Complete then
               Settle (E, Reply);
            else
               Ledger (E).Lost := True;   --  issued, reply not obtained: unknown
               Broken := True;
               exit;
            end if;
         end loop;
      end Collect_Replies;

      --  Translate the ledger into per-recipient results.
      procedure Map_Recipients is
      begin
         for I in 1 .. N loop
            declare
               L : Ledger_Entry renames Ledger (I + 1);
               St : Recipient_Status;
            begin
               if L.Settled then
                  case L.Cls is
                     when PR.Positive_Completion   => St := Accepted;
                     when PR.Transient_Negative    => St := Temp_Rejected;
                     when PR.Permanent_Negative    => St := Perm_Rejected;
                     when others                   => St := Perm_Rejected;
                  end case;
               elsif L.Lost then
                  St := Unknown;
               else
                  St := Not_Attempted;
               end if;
               Res.Rcpts (I) :=
                 (Id           => Env.Id (Env.Recipient (Recipients, I)),
                  Status       => St,
                  Reply_Code   => L.Code,
                  Reply_Class  => L.Cls,
                  Has_Enhanced => L.Has_Enh,
                  Enh_Class    => L.EC,
                  Enh_Subject  => L.ES,
                  Enh_Detail   => L.ED);
               if St = Accepted then
                  Res.Accepted := Res.Accepted + 1;
               end if;
            end;
         end loop;
      end Map_Recipients;

      --  Issue RSET when the session is synchronized, returning it to ready.
      --  Returns True when the session is left synchronized and reusable.
      function Try_Reset return Boolean is
         Dec   : constant SM.Decision :=
           SM.Evaluate (Mach, SM.Command_Sent (Cmd.Verb_Rset));
         Reply : PR.Reply;
         RR    : Read_Result;
      begin
         if not Dec.Accepted then
            return False;
         end if;
         if not Write_Command (Cmd.Rset) then
            return False;
         end if;
         Force (SM.Command_Sent (Cmd.Verb_Rset));
         Next_Reply (Reader, Conn.all, Limits, Mode, Errors.Reset_Phase, Reply, RR);
         return RR = Read_Complete
           and then PR.Class (Reply) = PR.Positive_Completion;
      end Try_Reset;

      --  === Content engines ==================================================

      Sink : Conn_Sink;

      --  The DATA path (section 33): DATA, the 354 intermediate, then the
      --  dot-stuffed body and the "CRLF.CRLF" terminator, then the final reply.
      procedure Run_Data is
         Dec     : constant SM.Decision :=
           SM.Evaluate (Mach, SM.Command_Sent (Cmd.Verb_Data));
         Reply   : PR.Reply;
         RR      : Read_Result;
         Ok      : Boolean;
         Opened  : Message_Sources.Open_Outcome;
      begin
         pragma Assert (Dec.Accepted);
         Res.Sent := True;
         if not Write_Command (Cmd.Data) then
            Hard_Fail
              (Errors.Make (Errors.Unavailable, Errors.Network_Domain,
                            Errors.Data_Command_Phase,
                            "smtplib.transaction.write-failed",
                            Transient => True, Retryable => True),
               Outcome_Not_Accepted_Transient, Reconnect => True);
            return;
         end if;
         Force (SM.Command_Sent (Cmd.Verb_Data));

         --  Await the 354 intermediate BEFORE opening the source.
         Next_Reply
           (Reader, Conn.all, Limits, Mode, Errors.Data_Command_Phase, Reply, RR);
         if RR /= Read_Complete then
            Hard_Fail
              (Errors.Make (Errors.Unavailable, Errors.Network_Domain,
                            Errors.Data_Command_Phase,
                            "smtplib.transaction.data-no-intermediate",
                            Transient => True, Retryable => True),
               Outcome_Not_Accepted_Transient, Reconnect => True);
            return;
         end if;
         if PR.Class (Reply) /= PR.Positive_Intermediate then
            --  DATA refused (e.g. 554): a definite rejection, no body sent.
            Force (SM.Reply_Received (PR.Class (Reply)));
            Res.Conf := Classify_Delivery
              (Terminator_Written => False,
               Event              => Ev_Negative_Final,
               Reply_Cls          => PR.Class (Reply));
            return;   --  session stays synchronized (a clean reply was read)
         end if;
         Force (SM.Reply_Received (PR.Positive_Intermediate));
         Res.Bound := Boundary_Data_Accepted;

         --  Open the source only now.
         Source.Open (Context, Opened);
         if Opened /= Message_Sources.Opened then
            Hard_Fail
              (Message_Sources.Source_Error ("smtplib.transaction.source-open"),
               Outcome_Not_Accepted_Transient, Reconnect => True);
            return;   --  server is mid-DATA: the connection is desynchronized
         end if;
         Res.Bound := Boundary_Source_Opened;

         --  Stream the body through the dot-stuffing transformer.
         declare
            T   : Data_X.Transformer :=
              Data_X.Init
                ((case Prepared.Line_Endings is
                     when Content_Is_Crlf => Data_X.Assume_Crlf,
                     when Normalize_Crlf  => Data_X.Canonicalize));
            Buf : Octet_Array (1 .. 4_096);
            Last : Natural;
            St  : Message_Sources.Read_Outcome;
         begin
            Sink.Conn := Conn;
            Res.Bound := Boundary_In_Progress;
            loop
               if Clocks.Cancel_Requested (Context) then
                  Source.Close;
                  Hard_Fail
                    (Errors.Make (Errors.Cancelled, Errors.Cancellation_Domain,
                                  Errors.Content_Transfer_Phase,
                                  "smtplib.transaction.cancelled"),
                     Classify_Delivery (False, Ev_Cancelled, PR.Nonstandard),
                     Reconnect => True);
                  return;
               end if;
               Source.Read (Buf, Last, St);
               case St is
                  when Message_Sources.Data_Available =>
                     Data_X.Feed (T, Buf (Buf'First .. Last), Sink, Ok);
                     if not Ok then
                        Source.Close;
                        Hard_Fail
                          (Errors.Make (Errors.Unavailable, Errors.Network_Domain,
                                        Errors.Content_Transfer_Phase,
                                        "smtplib.transaction.write-failed",
                                        Transient => True, Retryable => True),
                           Classify_Delivery
                             (False, Ev_Connection_Lost, PR.Nonstandard),
                           Reconnect => True);
                        return;
                     end if;
                  when Message_Sources.End_Of_Data =>
                     exit;
                  when Message_Sources.Read_Timed_Out =>
                     Source.Close;
                     Hard_Fail
                       (Errors.Make (Errors.Timeout, Errors.Content_Source_Domain,
                                     Errors.Content_Transfer_Phase,
                                     "smtplib.transaction.source-timeout"),
                        Classify_Delivery (False, Ev_Timed_Out, PR.Nonstandard),
                        Reconnect => True);
                     return;
                  when Message_Sources.Read_Cancelled =>
                     Source.Close;
                     Hard_Fail
                       (Errors.Make (Errors.Cancelled, Errors.Cancellation_Domain,
                                     Errors.Content_Transfer_Phase,
                                     "smtplib.transaction.cancelled"),
                        Classify_Delivery (False, Ev_Cancelled, PR.Nonstandard),
                        Reconnect => True);
                     return;
                  when Message_Sources.Read_Failed =>
                     Source.Close;
                     Hard_Fail
                       (Source.Last_Error,
                        Classify_Delivery
                          (False, Ev_Connection_Lost, PR.Nonstandard),
                        Reconnect => True);
                     return;
               end case;
            end loop;

            --  Emit the terminator.
            Res.Bound := Boundary_Terminator_Begun;
            Data_X.Finish (T, Sink, Ok);
            Source.Close;
            if not Ok then
               --  The terminator was not fully written: the server did not get
               --  "CRLF.CRLF", so the message was not committed -> Not_Accepted.
               Hard_Fail
                 (Errors.Make (Errors.Unavailable, Errors.Network_Domain,
                               Errors.Content_Transfer_Phase,
                               "smtplib.transaction.write-failed",
                               Transient => True, Retryable => True),
                  Classify_Delivery (False, Ev_Connection_Lost, PR.Nonstandard),
                  Reconnect => True);
               return;
            end if;
         end;

         --  The terminator is fully written: from here a lost reply is UNKNOWN.
         Res.Bound := Boundary_Terminator_Complete;
         Force (SM.Signal_Raised (SM.Sig_Data_Terminator));

         Next_Reply
           (Reader, Conn.all, Limits, Mode, Errors.Final_Acceptance_Phase,
            Reply, RR);
         case RR is
            when Read_Complete =>
               Force (SM.Reply_Received (PR.Class (Reply)));
               Res.Bound := Boundary_Final_Reply_Complete;
               if PR.Class (Reply) = PR.Positive_Completion then
                  Res.Conf := Outcome_Accepted;
               else
                  Res.Conf := Classify_Delivery
                    (True, Ev_Negative_Final, PR.Class (Reply));
               end if;
            when Read_Malformed =>
               Res.Conf := Classify_Delivery (True, Ev_Malformed, PR.Nonstandard);
               Res.Reconnect := True;
            when Read_Closed =>
               Res.Conf :=
                 Classify_Delivery (True, Ev_Connection_Lost, PR.Nonstandard);
               Res.Reconnect := True;
            when Read_Timeout =>
               Res.Conf := Classify_Delivery (True, Ev_Timed_Out, PR.Nonstandard);
               Res.Reconnect := True;
            when Read_Cancel =>
               Res.Conf := Classify_Delivery (True, Ev_Cancelled, PR.Nonstandard);
               Res.Reconnect := True;
         end case;
      end Run_Data;

      --  The BDAT path (section 34): length-prefixed opaque chunks framed with a
      --  one-chunk lookahead so the final chunk can be marked LAST without
      --  knowing the total size in advance. One reply per chunk (no pipelining).
      procedure Run_Bdat is
         Chunk_Size : constant Positive := Prepared.Chunk_Size;

         --  Fill Buf from the source; report the count, clean end, and failure.
         procedure Fill
           (Buf    : out Octet_Array;
            Len    : out Natural;
            Ended  : out Boolean;
            Failed : out Boolean)
         is
            Last : Natural;
            St   : Message_Sources.Read_Outcome;
         begin
            Len := 0;
            Ended := False;
            Failed := False;
            while Len < Buf'Length loop
               Source.Read (Buf (Buf'First + Len .. Buf'Last), Last, St);
               case St is
                  when Message_Sources.Data_Available =>
                     Len := Last - Buf'First + 1;
                  when Message_Sources.End_Of_Data =>
                     Ended := True;
                     exit;
                  when others =>
                     Failed := True;
                     exit;
               end case;
            end loop;
         end Fill;

         Cur      : Octet_Array (1 .. Chunk_Size);
         Cur_Len  : Natural;
         Nxt      : Octet_Array (1 .. Chunk_Size);
         Nxt_Len  : Natural;
         Cur_End  : Boolean;   --  the source ended while filling Cur
         Failed   : Boolean;
         Is_Last  : Boolean;
         Ok       : Boolean;
         Opened   : Message_Sources.Open_Outcome;
         Reply    : PR.Reply;
         RR       : Read_Result;

         procedure Abort_Before_Terminator (E : Errors.Error) is
         begin
            Source.Close;
            Hard_Fail
              (E, Classify_Delivery (False, Ev_Connection_Lost, PR.Nonstandard),
               Reconnect => True);
         end Abort_Before_Terminator;
      begin
         Res.Sent := True;
         Source.Open (Context, Opened);
         if Opened /= Message_Sources.Opened then
            Hard_Fail
              (Message_Sources.Source_Error ("smtplib.transaction.source-open"),
               Outcome_Not_Accepted_Transient, Reconnect => False);
            return;
         end if;
         Res.Bound := Boundary_Source_Opened;

         Sink.Conn := Conn;
         Fill (Cur, Cur_Len, Cur_End, Failed);
         if Failed then
            Abort_Before_Terminator
              (Errors.Make (Errors.Unavailable, Errors.Content_Source_Domain,
                            Errors.Content_Transfer_Phase,
                            "smtplib.transaction.source-read"));
            return;
         end if;

         loop
            --  Look ahead to decide whether Cur is the final chunk.
            if Cur_End then
               Is_Last := True;
               Nxt_Len := 0;
            else
               Fill (Nxt, Nxt_Len, Cur_End, Failed);
               if Failed then
                  Abort_Before_Terminator
                    (Errors.Make (Errors.Unavailable, Errors.Content_Source_Domain,
                                  Errors.Content_Transfer_Phase,
                                  "smtplib.transaction.source-read"));
                  return;
               end if;
               Is_Last := Nxt_Len = 0;
            end if;

            --  Gate + issue the BDAT command for this chunk (SMTP-001).
            declare
               Dec : constant SM.Decision :=
                 SM.Evaluate (Mach, SM.Bdat_Sent (Is_Last));
            begin
               pragma Assert (Dec.Accepted);
            end;
            if Is_Last then
               Res.Bound := Boundary_Terminator_Begun;
            else
               Res.Bound := Boundary_In_Progress;
            end if;

            Sink.Put (Bdat.Header (Octet_Count (Cur_Len), Is_Last), Ok);
            if Ok and then Cur_Len > 0 then
               Sink.Put (Cur (1 .. Cur_Len), Ok);
            end if;
            if not Ok then
               --  A chunk (or the LAST payload) was not fully written.
               Abort_Before_Terminator
                 (Errors.Make (Errors.Unavailable, Errors.Network_Domain,
                               Errors.Content_Transfer_Phase,
                               "smtplib.transaction.write-failed",
                               Transient => True, Retryable => True));
               return;
            end if;
            Force (SM.Bdat_Sent (Is_Last));
            if Is_Last then
               Res.Bound := Boundary_Terminator_Complete;   --  LAST fully written
            end if;

            --  One reply per chunk.
            Next_Reply
              (Reader, Conn.all, Limits, Mode,
               (if Is_Last then Errors.Final_Acceptance_Phase
                else Errors.Content_Transfer_Phase),
               Reply, RR);
            if RR /= Read_Complete then
               Source.Close;
               Res.Conf := Classify_Delivery
                 (Terminator_Written => Is_Last,
                  Event              => (case RR is
                                            when Read_Timeout => Ev_Timed_Out,
                                            when Read_Cancel  => Ev_Cancelled,
                                            when Read_Malformed => Ev_Malformed,
                                            when others       => Ev_Connection_Lost),
                  Reply_Cls          => PR.Nonstandard);
               Res.Reconnect := True;
               return;
            end if;
            Force (SM.Reply_Received (PR.Class (Reply)));

            if PR.Class (Reply) /= PR.Positive_Completion then
               --  A chunk was rejected: definite rejection, stop.
               Source.Close;
               Res.Bound := Boundary_Final_Reply_Complete;
               Res.Conf := Classify_Delivery
                 (Is_Last, Ev_Negative_Final, PR.Class (Reply));
               return;
            end if;

            if Is_Last then
               Source.Close;
               Res.Bound := Boundary_Final_Reply_Complete;
               Res.Conf := Outcome_Accepted;
               return;
            end if;

            --  Advance to the looked-ahead chunk.
            Cur (1 .. Nxt_Len) := Nxt (1 .. Nxt_Len);
            Cur_Len := Nxt_Len;
         end loop;
      end Run_Bdat;

      --  Whether the recipient policy permits sending content.
      function May_Send_Content return Boolean is
      begin
         if Res.Accepted = 0 then
            return False;   --  invariant TXN-002: no accepted recipient => none
         end if;
         if Prepared.Recip_Policy = Require_All then
            for I in 1 .. N loop
               if Res.Rcpts (I).Status /= Accepted then
                  return False;
               end if;
            end loop;
         end if;
         return True;
      end May_Send_Content;

   begin
      --  Initialise the result and the per-recipient placeholders.
      Res.Rcpt_Total := N;
      for I in 1 .. N loop
         Res.Rcpts (I) :=
           (Id => Env.Id (Env.Recipient (Recipients, I)), others => <>);
      end loop;

      --  The session must be open and ready.
      if not Sessions.Is_Open (Session) then
         Hard_Fail
           (Errors.Make (Errors.Conflict, Errors.Smtp_Protocol_Domain,
                         Errors.Preparation_Phase,
                         "smtplib.transaction.session-not-open"),
            Outcome_Not_Accepted_Transient, Reconnect => True);
         Result := Res;
         return;
      end if;
      if Sessions.Coarse_State (Session) /= SM.Session_Ready then
         Hard_Fail
           (Errors.Make (Errors.Conflict, Errors.Smtp_Protocol_Domain,
                         Errors.Preparation_Phase,
                         "smtplib.transaction.session-not-ready"),
            Outcome_Not_Accepted_Transient, Reconnect => True);
         Result := Res;
         return;
      end if;

      --  Generation check: reject a stale prepared transaction with NO wire
      --  write (section 29).
      if not Is_Valid_For (Prepared, Sessions.Capabilities (Session)) then
         Hard_Fail
           (Errors.Make (Errors.Conflict, Errors.Smtp_Protocol_Domain,
                         Errors.Preparation_Phase,
                         "smtplib.transaction.stale-generation"),
            Outcome_Not_Accepted_Transient, Reconnect => False);
         Result := Res;
         return;
      end if;

      Conn := Sessions.Connection (Session);
      if Conn = null then
         Hard_Fail
           (Errors.Make (Errors.Conflict, Errors.Smtp_Protocol_Domain,
                         Errors.Preparation_Phase,
                         "smtplib.transaction.session-not-open"),
            Outcome_Not_Accepted_Transient, Reconnect => True);
         Result := Res;
         return;
      end if;

      Mach := Ready_Machine;

      --  Build the ledger.
      Ledger (1) := (Kind => L_Mail, others => <>);
      for I in 1 .. N loop
         Ledger (I + 1) := (Kind => L_Rcpt, Rcpt => I, others => <>);
      end loop;

      --  --- MAIL + RCPT ----------------------------------------------------
      if Uses_Pipelining (Prepared) then
         --  Batch MAIL + RCPT within the pipelining command bound, then map the
         --  replies back to the ledger positionally.
         declare
            First : Positive := 1;
         begin
            while First <= N + 1 and then not Broken loop
               declare
                  Count : Natural := 0;
                  Bytes : Natural := 0;
                  Last  : Positive := First;
               begin
                  for E in First .. N + 1 loop
                     declare
                        C   : constant Cmd.Command := Command_Of (E);
                        Len : constant Natural := Cmd.Wire_Length (C);
                     begin
                        --  Bound the batch by command count and total bytes;
                        --  always place at least one command per batch.
                        exit when Count > 0
                          and then (Count >= Max_Cmds
                                    or else Bytes + Len > Max_Bytes);
                        Issue_Pipelined (E, C);
                        exit when Write_Failed;
                        Last := E;
                        Count := Count + 1;
                        Bytes := Bytes + Len;
                     end;
                  end loop;

                  if Write_Failed then
                     Hard_Fail
                       (Errors.Make (Errors.Unavailable, Errors.Network_Domain,
                                     Errors.Sender_Phase,
                                     "smtplib.transaction.write-failed",
                                     Transient => True, Retryable => True),
                        Outcome_Not_Accepted_Transient, Reconnect => True);
                     Sessions.Close (Session);
                     Result := Res;
                     return;
                  end if;

                  Collect_Replies (First, Last);
                  First := Last + 1;
               end;
            end loop;
         end;
      else
         --  Command-by-command: send MAIL, read its reply, and stop before the
         --  recipients if the sender was rejected.
         declare
            Dec : constant SM.Decision :=
              SM.Evaluate (Mach, SM.Command_Sent (Cmd.Verb_Mail));
         begin
            pragma Assert (Dec.Accepted);
         end;
         if not Write_Command (Command_Of (1)) then
            Hard_Fail
              (Errors.Make (Errors.Unavailable, Errors.Network_Domain,
                            Errors.Sender_Phase,
                            "smtplib.transaction.write-failed",
                            Transient => True, Retryable => True),
               Outcome_Not_Accepted_Transient, Reconnect => True);
            Sessions.Close (Session);
            Result := Res;
            return;
         end if;
         Force (SM.Command_Sent (Cmd.Verb_Mail));
         Collect_Replies (1, 1);

         if not Broken and then Ledger (1).Settled
           and then Ledger (1).Cls = PR.Positive_Completion
         then
            Force (SM.Reply_Received (PR.Positive_Completion));
            --  Send each recipient in turn.
            for I in 1 .. N loop
               exit when Broken;
               declare
                  Dec : constant SM.Decision :=
                    SM.Evaluate (Mach, SM.Command_Sent (Cmd.Verb_Rcpt));
               begin
                  pragma Assert (Dec.Accepted);
               end;
               if not Write_Command (Command_Of (I + 1)) then
                  Hard_Fail
                    (Errors.Make (Errors.Unavailable, Errors.Network_Domain,
                                  Errors.Recipient_Phase,
                                  "smtplib.transaction.write-failed",
                                  Transient => True, Retryable => True),
                     Outcome_Not_Accepted_Transient, Reconnect => True);
                  Sessions.Close (Session);
                  Result := Res;
                  return;
               end if;
               Force (SM.Command_Sent (Cmd.Verb_Rcpt));
               Collect_Replies (I + 1, I + 1);
               if Ledger (I + 1).Settled then
                  Force (SM.Reply_Received (Ledger (I + 1).Cls));
               end if;
            end loop;
         elsif Ledger (1).Settled then
            --  MAIL rejected: no recipients attempted, no content.
            Force (SM.Reply_Received (Ledger (1).Cls));
         end if;
      end if;

      --  A malformed reply or a mid-batch connection loss desynchronizes the
      --  session: map what we know, then reconnect.
      Map_Recipients;

      if Broken then
         --  Determine confidence: nothing was committed (content never sent).
         Res.Ok := True;
         Res.Conf := Outcome_Not_Accepted_Transient;
         Res.Reconnect := True;
         Sessions.Close (Session);
         Result := Res;
         return;
      end if;

      --  Handle a rejected MAIL FROM: definitely not accepted.
      if not Ledger (1).Settled
        or else Ledger (1).Cls /= PR.Positive_Completion
      then
         Res.Ok := True;
         Res.Conf :=
           (if Ledger (1).Settled
            then Classify_Delivery (False, Ev_Negative_Final, Ledger (1).Cls)
            else Outcome_Not_Accepted_Transient);
         --  A cleanly rejected sender leaves the session synchronized (ready).
         Result := Res;
         return;
      end if;

      --  --- Recipient policy (section 32) ----------------------------------
      if not May_Send_Content then
         Res.Ok := True;
         if Prepared.Recip_Policy = Require_All and then Res.Accepted < N then
            Res.Notes := Results.Append
              (Res.Notes,
               Results.Make_Warning (Results.Partial_Recipient_Rejection));
         end if;
         --  Definitely not accepted (no content sent).
         Res.Conf := Outcome_Not_Accepted_Transient;
         --  Return the session to ready when it is synchronized.
         if not Try_Reset then
            Res.Reconnect := True;
            Sessions.Close (Session);
         end if;
         Result := Res;
         return;
      end if;

      if Res.Accepted < N then
         Res.Notes := Results.Append
           (Res.Notes,
            Results.Make_Warning (Results.Partial_Recipient_Rejection));
      end if;

      --  --- Content (section 33 / 34) --------------------------------------
      Res.Ok := True;
      if Uses_Bdat (Prepared) then
         Run_Bdat;
      else
         Run_Data;
      end if;

      --  Close the session when the outcome is uncertain or desynchronized.
      if Res.Reconnect then
         Sessions.Close (Session);
      end if;

      Result := Res;
   end Execute;

end Smtplib.Transactions;
