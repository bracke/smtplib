--  Smtplib.Tls.Starttls -- body: the fail-closed STARTTLS orchestration.

with Smtplib.Limits;
with Smtplib.Protocol.Commands;

package body Smtplib.Tls.Starttls is

   package R renames Smtplib.Protocol_Replies;
   package Cmd renames Smtplib.Protocol.Commands;

   use type R.Parse_Status;
   use type Conns.Write_Status;
   use type Conns.Read_Status;
   use type Conns.Connection_Reference;

   ---------------------------------------------------------------------------
   --  Small transport helpers over a Connection'Class
   ---------------------------------------------------------------------------

   --  Write a whole command line; Ok is true only when every octet went.
   procedure Send_Line
     (Conn : in out Conns.Connection'Class;
      Data : Octet_Array;
      Ok   : out Boolean)
   is
      WR : Conns.Write_Result;
   begin
      Conn.Write_All (Data, WR);
      Ok := WR.Status = Conns.Fully_Written;
   end Send_Line;

   --  Drive one reply out of the connection into the parser, exactly like the
   --  session's own read loop: stop when the parser leaves Incomplete or the
   --  stream ends (a mid-reply closure becomes an incomplete failure).
   procedure Read_Reply
     (Conn   : in out Conns.Connection'Class;
      Parser : in out R.Reply_Parser;
      Status : out R.Parse_Status)
   is
      Buf      : Octet_Array (1 .. 512);
      Last     : Natural;
      RS       : Conns.Read_Status;
      Consumed : Natural;
   begin
      while R.Status (Parser) = R.Incomplete loop
         Conn.Read (Buf, Last, RS);
         case RS is
            when Conns.Received =>
               R.Feed (Parser, Buf (Buf'First .. Last), Consumed);
            when Conns.End_Of_Stream | Conns.Read_Failed =>
               R.Notify_Closed (Parser);
               exit;
            when Conns.Read_Timed_Out | Conns.Read_Cancelled =>
               exit;
         end case;
      end loop;
      Status := R.Status (Parser);
   end Read_Reply;

   --  Map a non-ok handshake status to a structured, classified TLS error.
   function Handshake_Reason (HS : Handshake_Status) return Errors.Error is
   begin
      case HS is
         when Handshake_Verification_Failed =>
            return Tls_Error
              (Errors.Verification_Failed, "smtplib.tls.verification-failed",
               "peer certificate or hostname verification failed");
         when Handshake_Unsupported =>
            return Tls_Error
              (Errors.Not_Supported, "smtplib.tls.property-unenforceable",
               "backend could not enforce a requested security property");
         when Handshake_No_Backend =>
            return Tls_Error
              (Errors.Unavailable, "smtplib.tls.no-backend-available",
               "no concrete TLS backend is available in this build; supply a "
               & "TLS-provider backend");
         when others =>
            return Tls_Error
              (Errors.Unavailable, "smtplib.tls.handshake-failed");
      end case;
   end Handshake_Reason;

   ---------------------------------------------------------------------------
   --  The orchestration
   ---------------------------------------------------------------------------

   procedure Perform
     (Plaintext : Network.Connections.Connection_Reference;
      Backend   : in out Tls_Backend'Class;
      Settings  : Tls_Settings;
      Policy    : Starttls_Policy;
      Identity  : Network.Ehlo_Identity;
      Hostname  : String;
      Pre_Tls   : Smtplib.Capabilities.Capability_Set;
      Context   : Network.Connections.Operation_Context;
      Mode      : Smtplib.Protocol_Replies.Parse_Mode :=
        Smtplib.Protocol_Replies.Strict;
      Result    : out Starttls_Result)
   is
      Limits : constant Smtplib.Limits.Resource_Limits := Context.Limits;
      Parser : R.Reply_Parser :=
        R.New_Parser (Limits, Mode, Errors.Tls_Phase);
      PS     : R.Parse_Status;
      Wrote  : Boolean;

      --  Close the connection and record a fail-closed result: not reusable, no
      --  plaintext fallback (invariant TLS-002).
      procedure Fail_Closed
        (O    : Starttls_Outcome;
         E    : Errors.Error;
         Conn : Conns.Connection_Reference) is
      begin
         if Conn /= null then
            Conn.Close;
         end if;
         Result :=
           (The_Outcome => O,
            Reusable    => False,
            Closed      => True,
            Conn        => null,
            Post_Caps   => Caps.Empty,
            Meta        => No_Metadata,
            Err         => E,
            Notes       =>
              Smtplib.Results.Append
                (Smtplib.Results.No_Warnings,
                 Smtplib.Results.Make_Warning
                   (Smtplib.Results.Session_Not_Reusable, "starttls-failed")));
      end Fail_Closed;

   begin
      --  Policy gate. A skipped upgrade leaves a reusable plaintext session; a
      --  Required policy with STARTTLS unavailable fails closed.
      case Policy is
         when Disabled =>
            Result := (The_Outcome => Skipped_Disabled, Reusable => True,
                       Closed => False, others => <>);
            return;
         when Opportunistic =>
            if not Caps.Supports (Pre_Tls, Caps.Cap_Starttls) then
               Result := (The_Outcome => Skipped_Not_Advertised,
                          Reusable => True, Closed => False, others => <>);
               return;
            end if;
         when Required =>
            if not Caps.Supports (Pre_Tls, Caps.Cap_Starttls) then
               Fail_Closed
                 (Required_Not_Advertised,
                  Tls_Error
                    (Errors.Not_Supported,
                     "smtplib.tls.starttls-not-advertised",
                     "STARTTLS required but not advertised"),
                  Plaintext);
               return;
            end if;
      end case;

      --  1. Send STARTTLS and await a positive 220.
      Send_Line (Plaintext.all, Cmd.Wire (Cmd.Starttls), Wrote);
      if not Wrote then
         Fail_Closed
           (Command_Refused,
            Tls_Error (Errors.Unavailable, "smtplib.tls.starttls-write-failed"),
            Plaintext);
         return;
      end if;

      Read_Reply (Plaintext.all, Parser, PS);
      if PS /= R.Complete
        or else not R.Is_Positive (R.Current_Reply (Parser))
      then
         --  A refused 220 (or a broken reply): close, no plaintext fallback.
         Fail_Closed
           (Command_Refused,
            Tls_Error (Errors.Rejected, "smtplib.tls.starttls-refused",
                       "server refused the STARTTLS upgrade"),
            Plaintext);
         return;
      end if;

      --  2. On 220: invoke the backend to secure the connection.
      declare
         Secured_Ref : Conns.Connection_Reference;
         Meta        : Tls_Metadata;
         HS          : Handshake_Status;
      begin
         Backend.Establish
           (Plaintext, Settings, Hostname, Context, Secured_Ref, Meta, HS);

         if HS /= Handshake_Ok or else Secured_Ref = null then
            --  A failed or unverified handshake: close whatever we hold, fail
            --  closed. The connection is never used for a further command.
            if Secured_Ref /= null then
               Fail_Closed (Handshake_Error, Handshake_Reason (HS), Secured_Ref);
            else
               Fail_Closed (Handshake_Error, Handshake_Reason (HS), Plaintext);
            end if;
            return;
         end if;

         --  3. Success: discard the pre-TLS capabilities and re-EHLO on the
         --  encrypted connection.
         declare
            E : constant Cmd.Command := Cmd.Ehlo (Identity);
         begin
            if not Cmd.Is_Valid (E) then
               Fail_Closed
                 (Rehello_Failed,
                  Tls_Error (Errors.Internal_Error, "smtplib.tls.ehlo-invalid"),
                  Secured_Ref);
               return;
            end if;
            Send_Line (Secured_Ref.all, Cmd.Wire (E), Wrote);
         end;
         if not Wrote then
            Fail_Closed
              (Rehello_Failed,
               Tls_Error (Errors.Unavailable, "smtplib.tls.ehlo-write-failed"),
               Secured_Ref);
            return;
         end if;

         R.Reset (Parser);
         Read_Reply (Secured_Ref.all, Parser, PS);
         if PS /= R.Complete
           or else not R.Is_Positive (R.Current_Reply (Parser))
         then
            Fail_Closed
              (Rehello_Failed,
               Tls_Error (Errors.Rejected,
                          "smtplib.tls.post-tls-ehlo-refused"),
               Secured_Ref);
            return;
         end if;

         --  Discard pre-TLS capabilities and parse the new set: After_Starttls
         --  bumps the generation and flags the snapshot post-TLS (TLS-003).
         declare
            PO : constant Caps.Parse_Outcome :=
              Caps.After_Starttls
                (Pre_Tls, R.Current_Reply (Parser), Limits, Mode);
         begin
            if Caps.Is_Failure (PO) then
               Fail_Closed (Rehello_Failed, Caps.Error (PO), Secured_Ref);
               return;
            end if;
            --  Policy re-evaluation: TLS is active and the authoritative
            --  capabilities are now the post-TLS snapshot. Expose "TLS active +
            --  post-TLS capabilities" as the precondition state; no
            --  authentication happens here (that is a later phase).
            Result :=
              (The_Outcome => Established,
               Reusable    => True,
               Closed      => False,
               Conn        => Secured_Ref,
               Post_Caps   => Caps.Snapshot (PO),
               Meta        => Meta,
               Err         =>
                 Tls_Error (Errors.Internal_Error, "smtplib.tls.none"),
               Notes       => Caps.Warnings (PO));
         end;
      end;
   end Perform;

end Smtplib.Tls.Starttls;
