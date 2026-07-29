--  Smtplib.Sessions -- body: the SMTP session engine.

with Smtplib.Diagnostics;
with Smtplib.Protocol.Commands;
with Smtplib.Reporting;
with Smtplib.Tls.Starttls;

package body Smtplib.Sessions is

   package Cmd renames Smtplib.Protocol.Commands;
   package Diag renames Smtplib.Diagnostics;
   package ST renames Smtplib.Tls.Starttls;
   package Tls renames Smtplib.Tls;

   use type Conns.Read_Status;
   use type Conns.Write_Status;
   use type Conns.Connection_Reference;
   use type Connectors.Connect_Status;
   use type Resolution.Resolve_Status;
   use type PR.Parse_Status;
   use type PR.Reply_Class;
   use type Net.Connection_Security;
   use type Proxies.Proxy_Kind;
   use type SM.Protocol_State;
   use type Tls.Handshake_Status;
   use type Tls.Starttls_Policy;
   use type Tls.Verification_Result;
   use type ST.Starttls_Outcome;

   ---------------------------------------------------------------------------
   --  Small text helper
   ---------------------------------------------------------------------------

   --  A non-negative integer without the leading space GNAT's 'Image produces.
   function Img (N : Natural) return String is
      S : constant String := Natural'Image (N);
   begin
      return S (S'First + 1 .. S'Last);
   end Img;

   ---------------------------------------------------------------------------
   --  Warning merging
   ---------------------------------------------------------------------------

   function Merge
     (Into, From : Results.Warning_List) return Results.Warning_List
   is
      R : Results.Warning_List := Into;
   begin
      for I in 1 .. Results.Length (From) loop
         R := Results.Append (R, Results.Element (From, I));
      end loop;
      return R;
   end Merge;

   ---------------------------------------------------------------------------
   --  Error builders
   ---------------------------------------------------------------------------

   --  Map an open phase to the corresponding structured-error phase.
   function EPhase (P : Open_Phase) return Errors.Operation_Phase is
     (case P is
         when Phase_Local_Validation => Errors.Configuration_Phase,
         when Phase_Resolution       => Errors.Resolution_Phase,
         when Phase_Racing           => Errors.Connection_Phase,
         when Phase_Proxy            => Errors.Proxy_Phase,
         when Phase_Implicit_Tls     => Errors.Tls_Phase,
         when Phase_Greeting         => Errors.Greeting_Phase,
         when Phase_Ehlo             => Errors.Capability_Negotiation_Phase,
         when Phase_Starttls         => Errors.Tls_Phase,
         when Phase_Post_Tls_Ehlo    => Errors.Capability_Negotiation_Phase,
         when Phase_Authentication   => Errors.Authentication_Phase,
         when Phase_Ready            => Errors.Configuration_Phase);

   function Config_Err (Key : String) return Errors.Error is
     (Errors.Make
        (Errors.Invalid_Input, Errors.Configuration_Domain,
         Errors.Configuration_Phase, Key));

   function Malformed_Err (P : Open_Phase) return Errors.Error is
     (Errors.Make
        (Errors.Malformed_Input, Errors.Smtp_Protocol_Domain, EPhase (P),
         "smtplib.session.malformed-reply"));

   function Lost_Err (P : Open_Phase) return Errors.Error is
     (Errors.Make
        (Errors.Unavailable, Errors.Network_Domain, EPhase (P),
         "smtplib.session.connection-lost",
         Transient => True, Retryable => True));

   function Timeout_Err (P : Open_Phase) return Errors.Error is
     (Errors.Make
        (Errors.Timeout, Errors.Network_Domain, EPhase (P),
         "smtplib.session.timeout", Transient => True, Retryable => True));

   function Cancel_Err (P : Open_Phase) return Errors.Error is
     (Errors.Make
        (Errors.Cancelled, Errors.Cancellation_Domain, EPhase (P),
         "smtplib.session.cancelled"));

   function Write_Err (P : Open_Phase) return Errors.Error is
     (Errors.Make
        (Errors.Unavailable, Errors.Network_Domain, EPhase (P),
         "smtplib.session.write-failed",
         Transient => True, Retryable => True));

   function Resolve_Err (S : Resolution.Resolve_Status) return Errors.Error is
     (case S is
         when Resolution.Name_Not_Found =>
            Errors.Make
              (Errors.Unavailable, Errors.Resolution_Domain,
               Errors.Resolution_Phase, "smtplib.session.dns-not-found"),
         when Resolution.Resolve_Timed_Out =>
            Errors.Make
              (Errors.Timeout, Errors.Resolution_Domain,
               Errors.Resolution_Phase, "smtplib.session.dns-timeout",
               Transient => True, Retryable => True),
         when Resolution.Resolve_Cancelled =>
            Errors.Make
              (Errors.Cancelled, Errors.Cancellation_Domain,
               Errors.Resolution_Phase, "smtplib.session.dns-cancelled"),
         when others =>
            Errors.Make
              (Errors.Unavailable, Errors.Resolution_Domain,
               Errors.Resolution_Phase, "smtplib.session.dns-failed",
               Transient => True, Retryable => True));

   function Connect_Err (S : Connectors.Connect_Status) return Errors.Error is
     (case S is
         when Connectors.Connect_Refused =>
            Errors.Make
              (Errors.Unavailable, Errors.Network_Domain,
               Errors.Connection_Phase, "smtplib.session.connect-refused",
               Transient => True, Retryable => True),
         when Connectors.Connect_Timed_Out =>
            Errors.Make
              (Errors.Timeout, Errors.Network_Domain, Errors.Connection_Phase,
               "smtplib.session.connect-timeout",
               Transient => True, Retryable => True),
         when Connectors.Connect_Cancelled =>
            Errors.Make
              (Errors.Cancelled, Errors.Cancellation_Domain,
               Errors.Connection_Phase, "smtplib.session.connect-cancelled"),
         when others =>
            Errors.Make
              (Errors.Unavailable, Errors.Network_Domain,
               Errors.Connection_Phase, "smtplib.session.connect-failed",
               Transient => True, Retryable => True));

   function Handshake_Err (HS : Tls.Handshake_Status) return Errors.Error is
     (case HS is
         when Tls.Handshake_Verification_Failed =>
            Errors.Make
              (Errors.Verification_Failed, Errors.Tls_Domain, Errors.Tls_Phase,
               "smtplib.session.tls-verification-failed"),
         when Tls.Handshake_Unsupported =>
            Errors.Make
              (Errors.Not_Supported, Errors.Tls_Domain, Errors.Tls_Phase,
               "smtplib.session.tls-unsupported"),
         when Tls.Handshake_No_Backend =>
            Errors.Make
              (Errors.Unavailable, Errors.Tls_Domain, Errors.Tls_Phase,
               "smtplib.session.tls-no-backend"),
         when others =>
            Errors.Make
              (Errors.Unavailable, Errors.Tls_Domain, Errors.Tls_Phase,
               "smtplib.session.tls-handshake-failed", Transient => True));

   --  A greeting error, distinguishing a 421 shutdown from other non-2xx codes.
   function Greeting_Err (Reply : PR.Reply) return Errors.Error is
      Code : constant Natural := PR.Code (Reply);
      Base : constant Errors.Error :=
        (if Code = 421 then
            Errors.Make
              (Errors.Unavailable, Errors.Smtp_Protocol_Domain,
               Errors.Greeting_Phase, "smtplib.session.greeting-unavailable",
               Transient => True, Retryable => True,
               Context => "server signalled 421 (service not available)")
         elsif PR.Class (Reply) = PR.Transient_Negative then
            Errors.Make
              (Errors.Unavailable, Errors.Smtp_Protocol_Domain,
               Errors.Greeting_Phase, "smtplib.session.greeting-transient",
               Transient => True, Retryable => True)
         else
            Errors.Make
              (Errors.Rejected, Errors.Smtp_Protocol_Domain,
               Errors.Greeting_Phase, "smtplib.session.greeting-rejected"));
   begin
      return Errors.With_Argument (Base, "code", Img (Code));
   end Greeting_Err;

   --  An EHLO-rejected error carrying the reply code.
   function Ehlo_Err (Reply : PR.Reply) return Errors.Error is
      Code : constant Natural := PR.Code (Reply);
      Base : constant Errors.Error :=
        (if PR.Class (Reply) = PR.Transient_Negative then
            Errors.Make
              (Errors.Unavailable, Errors.Smtp_Protocol_Domain,
               Errors.Capability_Negotiation_Phase,
               "smtplib.session.ehlo-transient",
               Transient => True, Retryable => True)
         else
            Errors.Make
              (Errors.Rejected, Errors.Smtp_Protocol_Domain,
               Errors.Capability_Negotiation_Phase,
               "smtplib.session.ehlo-rejected"));
   begin
      return Errors.With_Argument (Base, "code", Img (Code));
   end Ehlo_Err;

   ---------------------------------------------------------------------------
   --  Transport helpers over a Connection'Class
   ---------------------------------------------------------------------------

   --  Write a whole command line; Ok is true only when every octet went.
   procedure Send_Cmd
     (Conn : in out Conns.Connection'Class;
      C    : Cmd.Command;
      Ok   : out Boolean)
   is
      WR : Conns.Write_Result;
   begin
      Conn.Write_All (Cmd.Wire (C), WR);
      Ok := WR.Status = Conns.Fully_Written;
   end Send_Cmd;

   --  The definite outcome of reading one reply.
   type Read_Outcome is
     (Read_Complete,   --  a full reply is available in the parser
      Read_Malformed,  --  the reply was malformed
      Read_Closed,     --  the connection closed (mid-reply or clean)
      Read_Timeout,    --  a read deadline was reached
      Read_Cancel);    --  cancellation was requested during the read

   --  Drive exactly one reply out of the connection into the parser, exactly
   --  like the STARTTLS orchestration's own read loop.
   procedure Read_One_Reply
     (Conn    : in out Conns.Connection'Class;
      Parser  : in out PR.Reply_Parser;
      Outcome : out Read_Outcome)
   is
      Buf      : Octet_Array (1 .. 512);
      Last     : Natural;
      RS       : Conns.Read_Status;
      Consumed : Natural;
   begin
      while PR.Status (Parser) = PR.Incomplete loop
         Conn.Read (Buf, Last, RS);
         case RS is
            when Conns.Received =>
               PR.Feed (Parser, Buf (Buf'First .. Last), Consumed);
            when Conns.End_Of_Stream | Conns.Read_Failed =>
               PR.Notify_Closed (Parser);
               exit;
            when Conns.Read_Timed_Out =>
               Outcome := Read_Timeout;
               return;
            when Conns.Read_Cancelled =>
               Outcome := Read_Cancel;
               return;
         end case;
      end loop;

      case PR.Status (Parser) is
         when PR.Complete =>
            Outcome := Read_Complete;
         when PR.Failed =>
            Outcome := (if PR.Is_Incomplete (Parser)
                        then Read_Closed else Read_Malformed);
         when PR.Incomplete =>
            Outcome := Read_Closed;  --  clean close with nothing buffered
      end case;
   end Read_One_Reply;

   ---------------------------------------------------------------------------
   --  State-machine advance
   ---------------------------------------------------------------------------

   --  Advance the session machine by an event that must be legal by
   --  construction (a deterministic step of the open/reset/quit sequence). An
   --  illegal transition here is an internal sequencing error, caught by the
   --  runtime assertion under -gnata.
   procedure Force (Sess : in out Session; Ev : SM.Client_Event) is
      Accepted : Boolean;
      Reason   : SM.Reject_Reason;
   begin
      SM.Step (Sess.Mach, Ev, Accepted, Reason);
      pragma Assert (Accepted);
   end Force;

   ---------------------------------------------------------------------------
   --  Connection lifecycle
   ---------------------------------------------------------------------------

   procedure Close_Conn (Sess : in out Session) is
   begin
      if Sess.Conn /= null then
         Sess.Conn.Close;
         Sess.Conn := null;
      end if;
   end Close_Conn;

   procedure Close (Sess : in out Session) is
   begin
      Close_Conn (Sess);
      Force (Sess, SM.Signal_Raised (SM.Sig_Closed));
      Sess.Reuse := Closed;
   end Close;

   ---------------------------------------------------------------------------
   --  Per-phase operation context (section 36)
   ---------------------------------------------------------------------------

   --  Derive a phase-bounded context from the base context: when a clock is
   --  attached, the phase deadline is Span from now; otherwise the base
   --  deadline governs.
   function Phase_Ctx
     (Base : Clocks.Operation_Context; Span : Duration)
      return Clocks.Operation_Context is
     (if Base.Clock /= null then
         Clocks.Make_Context
           (Clock   => Base.Clock,
            Cancel  => Base.Cancel,
            Timeout => Clocks.Deadline_After (Base.Clock.all, Span),
            Limits  => Base.Limits)
      else
         Base);

   ---------------------------------------------------------------------------
   --  Recording connector: wraps the caller's connector and records every
   --  connect attempt, so the driver's aggregate is refined into a per-address
   --  connection-attempt history (section 28).
   ---------------------------------------------------------------------------

   type Recording_Connector (Inner : access Connectors.Connector'Class) is
     new Connectors.Connector with record
      Hist  : Attempt_Array := [others => <>];
      Count : Attempt_Range := 0;
   end record;

   overriding procedure Connect
     (This          : in out Recording_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clocks.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status);

   overriding procedure Connect
     (This          : in out Recording_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clocks.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status) is
   begin
      This.Inner.Connect (Target, Endpoint_Info, Context, Conn, Status);
      if This.Count < Max_Attempts_Recorded then
         This.Count := This.Count + 1;
         This.Hist (This.Count) := (Addr => Target, Stat => Status);
      end if;
   end Connect;

   ---------------------------------------------------------------------------
   --  Reuse classification (section 37) -- SAFETY-CRITICAL (SMTP-REUSE-001)
   ---------------------------------------------------------------------------

   function Classify
     (M      : SM.Machine;
      Signal : Reuse_Signal := No_Reuse_Concern) return Session_Reusability
   is
      St      : constant SM.Protocol_State := SM.State (M);
      Concern : constant Boolean :=
        Signal.Malformed_Reply or else Signal.Unexpected_Sequence
        or else Signal.Tls_Failure or else Signal.Connection_Lost
        or else Signal.Uncertain_Timeout or else Signal.Content_Cancelled
        or else Signal.Server_421 or else Signal.Unknown_Acceptance;
   begin
      --  A closed session is Closed; a failed one must be reconnected.
      if St = SM.Closed then
         return Closed;
      end if;
      if St = SM.Failed then
         return Must_Reconnect;
      end if;

      --  Any concern, or an outstanding reply (a command whose reply has not
      --  settled), leaves the peer's position uncertain: never Reusable.
      if Concern or else SM.Awaiting_Reply (M) then
         return Must_Reconnect;
      end if;

      --  Known synchronized: Ready is reusable; an open transaction that a safe
      --  RSET can clear is reusable after a reset; everything else reconnects.
      case St is
         when SM.Ready =>
            return Reusable;
         when SM.Mail_Sent | SM.Rcpt_Sent | SM.Bdat_Sending =>
            return Reusable_After_Reset;
         when others =>
            return Must_Reconnect;
      end case;
   end Classify;

   ---------------------------------------------------------------------------
   --  Constructors
   ---------------------------------------------------------------------------

   function Make_Config
     (Endpoint          : Net.Endpoint;
      Tls_Settings      : Smtplib.Tls.Tls_Settings := Smtplib.Tls.Make_Settings;
      Starttls          : Smtplib.Tls.Starttls_Policy :=
        Smtplib.Tls.Opportunistic;
      Proxy             : Proxies.Proxy_Settings :=
        Proxies.Make_Proxy_Settings (Proxies.No_Proxy);
      Family            : Net.Family_Preference := Net.No_Preference;
      Auto_Authenticate : Boolean := False;
      Auth_Policy       : Auth.Selection_Policy := Auth.Default_Policy;
      Allow_Helo_Fallback : Boolean := False;
      Mode              : PR.Parse_Mode := PR.Strict;
      Timeouts          : Phase_Timeouts := Default_Timeouts)
      return Session_Config is
     (Endpoint            => Endpoint,
      Tls_Settings        => Tls_Settings,
      Starttls_Pol        => Starttls,
      Proxy               => Proxy,
      Family              => Family,
      Auto_Authenticate   => Auto_Authenticate,
      Auth_Policy         => Auth_Policy,
      Allow_Helo_Fallback => Allow_Helo_Fallback,
      Mode                => Mode,
      Timeouts            => Timeouts);

   function Make_Backends
     (Resolver    : access Resolution.Resolver'Class;
      Connector   : access Connectors.Connector'Class;
      Tls_Backend : access Smtplib.Tls.Tls_Backend'Class := null;
      Provider    : access Auth.Credential_Provider'Class := null;
      Random      : access Smtplib.Extensions.Random_Source'Class := null;
      Driver      : Connectors.Race_Driver := Connectors.Sequential_Driver)
      return Session_Backends is
     (Resolver    => Resolver,
      Connector   => Connector,
      Tls_Backend => Tls_Backend,
      Provider    => Provider,
      Random      => Random,
      Driver      => Driver);

   ---------------------------------------------------------------------------
   --  Open (section 28): the ordered open sequence
   ---------------------------------------------------------------------------

   procedure Open
     (Sess     : in out Session;
      Config   : Session_Config;
      Backends : Session_Backends;
      Context  : Clocks.Operation_Context;
      Result   : out Open_Result)
   is
      Sec  : constant Net.Connection_Security :=
        Net.Endpoint_Security (Config.Endpoint);
      Host : constant String :=
        Net.Host_Image (Net.Endpoint_Host (Config.Endpoint));
      SNI  : constant String := Net.Endpoint_Tls_Server_Name (Config.Endpoint);

      Conn  : Conns.Connection_Reference := null;
      Addrs : Resolution.Resolved_Addresses;

      --  Emit one bounded, locale-neutral, non-authoritative diagnostic event
      --  through the operation context's reporter, when one is attached. The
      --  reporter redacts the event for the configured privacy mode before it
      --  reaches any sink (DIAG-002) and contains any sink exception
      --  (DIAG-001), so this call can never alter the open sequence. Only
      --  non-sensitive metadata (phase, reply codes, message keys, counts) is
      --  ever placed in an event here: no address, subject, body, or secret.
      procedure Emit_Diag
        (Kind : Diag.Event_Kind;
         Ph   : Errors.Operation_Phase;
         Name : String := "";
         Val  : String := "")
      is
      begin
         if Context.Reporter /= null then
            declare
               E : Diag.Event := Diag.Make_Event (Kind, Ph);
            begin
               if Name'Length > 0 then
                  E := Diag.With_Field (E, Name, Val, Diag.Public_Field);
               end if;
               Smtplib.Reporting.Emit (Context.Reporter.all, E);
            end;
         end if;
      end Emit_Diag;

      --  Record a fail-closed open: name the phase, carry the error, leave the
      --  session closed and not reusable (SMTP-REUSE-001). The attempt history
      --  already recorded in Result is preserved.
      procedure Fail
        (P          : Open_Phase;
         E          : Errors.Error;
         Close_It   : Boolean := True)
      is
      begin
         Emit_Diag
           (Diag.Failure_Observed, EPhase (P), "reason", Errors.Message_Key (E));
         if Close_It and then Conn /= null then
            Conn.Close;
         end if;
         Conn := null;
         Sess.Conn := null;
         Sess.Reuse := Must_Reconnect;
         Result.Opened := False;
         Result.Phase  := P;
         Result.Err    := E;
         Result.Reuse  := Must_Reconnect;
         Result.Notes  := Sess.Notes;
      end Fail;

      --  Cancellation / deadline gate before each phase.
      function Interrupted (P : Open_Phase) return Boolean is
      begin
         if Clocks.Cancel_Requested (Context) then
            Fail (P, Cancel_Err (P));
            return True;
         elsif Clocks.Deadline_Reached (Context) then
            Fail (P, Timeout_Err (P));
            return True;
         end if;
         return False;
      end Interrupted;

      --  Parse a positive EHLO reply into the session's capability snapshot.
      procedure Parse_Caps (Reply : PR.Reply; Post_Tls : Boolean; Ok : out Boolean)
      is
         PO : constant Caps.Parse_Outcome :=
           Caps.Parse
             (Reply, Context.Limits, Config.Mode,
              Post_Tls => Post_Tls, Generation => 1);
      begin
         Sess.Notes := Merge (Sess.Notes, Caps.Warnings (PO));
         if Caps.Is_Failure (PO) then
            Fail (Phase_Ehlo, Caps.Error (PO));
            Ok := False;
         else
            Sess.Cap_Set := Caps.Snapshot (PO);
            Ok := True;
         end if;
      end Parse_Caps;

   begin
      --  Fresh session state.
      Close_Conn (Sess);
      Sess.Mach      := SM.Initial;
      Sess.Cap_Set   := Caps.Empty;
      Sess.Meta      := Tls.No_Metadata;
      Sess.Has_Tls   := False;
      Sess.Authed    := False;
      Sess.Helo_Used := False;
      Sess.Reuse     := Closed;
      Sess.Endpoint  := Config.Endpoint;
      Sess.Limits    := Context.Limits;
      Sess.Mode      := Config.Mode;
      Sess.Notes     := Results.No_Warnings;

      Result :=
        (Opened => False, Phase => Phase_Local_Validation, Err => Default_Error,
         Reuse => Must_Reconnect, Notes => Results.No_Warnings, Count => 0,
         Attempts => [others => <>]);

      -----------------------------------------------------------------------
      --  1. Local validation
      -----------------------------------------------------------------------
      if Interrupted (Phase_Local_Validation) then
         return;
      end if;
      if Backends.Resolver = null or else Backends.Connector = null then
         Fail (Phase_Local_Validation,
               Config_Err ("smtplib.session.missing-transport-backend"));
         return;
      end if;
      if Host'Length = 0 then
         Fail (Phase_Local_Validation,
               Config_Err ("smtplib.session.empty-host"));
         return;
      end if;
      if Net.Ehlo_Image (Net.Endpoint_Ehlo (Config.Endpoint))'Length = 0 then
         --  Never invent a privacy-sensitive identity: the caller must supply
         --  an explicit EHLO identity.
         Fail (Phase_Local_Validation,
               Config_Err ("smtplib.session.ehlo-identity-required"));
         return;
      end if;
      if Sec in Net.Implicit_Tls | Net.Starttls
        and then Backends.Tls_Backend = null
      then
         Fail (Phase_Local_Validation,
               Config_Err ("smtplib.session.tls-backend-required"));
         return;
      end if;
      if Config.Auto_Authenticate
        and then (Backends.Provider = null or else Backends.Random = null)
      then
         Fail (Phase_Local_Validation,
               Config_Err ("smtplib.session.auth-backends-required"));
         return;
      end if;

      -----------------------------------------------------------------------
      --  2. DNS resolution
      -----------------------------------------------------------------------
      if Interrupted (Phase_Resolution) then
         return;
      end if;
      Force (Sess, SM.Signal_Raised (SM.Sig_Resolving));
      declare
         Ctx_R : constant Clocks.Operation_Context :=
           Phase_Ctx (Context, Config.Timeouts.Resolution);
         RStat : Resolution.Resolve_Status;
      begin
         Backends.Resolver.Resolve
           (Net.Endpoint_Host (Config.Endpoint), Config.Family, Ctx_R,
            Addrs, RStat);
         if RStat /= Resolution.Resolved then
            Fail (Phase_Resolution, Resolve_Err (RStat), Close_It => False);
            return;
         end if;
         if Resolution.Count (Addrs) = 0 then
            Fail (Phase_Resolution,
                  Errors.Make
                    (Errors.Unavailable, Errors.Resolution_Domain,
                     Errors.Resolution_Phase,
                     "smtplib.session.no-addresses",
                     Transient => True, Retryable => True),
                  Close_It => False);
            return;
         end if;
      end;
      Emit_Diag
        (Diag.Connection_Attempted, Errors.Resolution_Phase,
         "addresses", Img (Resolution.Count (Addrs)));

      -----------------------------------------------------------------------
      --  3. Bounded address racing
      -----------------------------------------------------------------------
      if Interrupted (Phase_Racing) then
         return;
      end if;
      Force (Sess, SM.Signal_Raised (SM.Sig_Connecting));
      declare
         Ctx_C : constant Clocks.Operation_Context :=
           Phase_Ctx (Context, Config.Timeouts.Connect);
         Policy : constant Connectors.Attempt_Policy :=
           Connectors.Policy_From (Context.Limits);
         Rec      : Recording_Connector (Inner => Backends.Connector);
         Attempts : Smtplib.Attempt_Count;
         CStat    : Connectors.Connect_Status;
      begin
         Backends.Driver
           (Rec, Addrs, Config.Endpoint, Policy, Ctx_C, Conn, Attempts, CStat);
         Result.Count := Rec.Count;
         for I in 1 .. Rec.Count loop
            Result.Attempts (I) := Rec.Hist (I);
         end loop;
         if CStat /= Connectors.Connected or else Conn = null then
            Conn := null;
            Fail (Phase_Racing, Connect_Err (CStat), Close_It => False);
            return;
         end if;
      end;
      Sess.Conn := Conn;
      Emit_Diag (Diag.Connection_Attempted, Errors.Connection_Phase);

      -----------------------------------------------------------------------
      --  4. Proxy negotiation (if configured)
      -----------------------------------------------------------------------
      if Proxies.Kind (Config.Proxy) /= Proxies.No_Proxy then
         if Interrupted (Phase_Proxy) then
            return;
         end if;
         Force (Sess, SM.Signal_Raised (SM.Sig_Proxy_Done));
         declare
            Ctx_P : constant Clocks.Operation_Context :=
              Phase_Ctx (Context, Config.Timeouts.Proxy);
            Target : constant Proxies.Proxy_Target :=
              Proxies.Domain_Destination
                (Host, Net.Endpoint_Port (Config.Endpoint));
            TR : Proxies.Tunnel_Result;
         begin
            case Proxies.Kind (Config.Proxy) is
               when Proxies.Http_Connect =>
                  Proxies.Http_Connect_Tunnel
                    (Conn.all, Config.Proxy, Target, Ctx_P, TR);
               when Proxies.Socks5 =>
                  Proxies.Socks5_Tunnel
                    (Conn.all, Config.Proxy, Target, Ctx_P, TR);
               when Proxies.No_Proxy =>
                  null;
            end case;
            Sess.Notes := Merge (Sess.Notes, Proxies.Warnings (TR));
            if not Proxies.Is_Established (TR) then
               Fail (Phase_Proxy, Proxies.Error (TR));
               return;
            end if;
         end;
         Emit_Diag (Diag.Connection_Attempted, Errors.Proxy_Phase);
      end if;

      -----------------------------------------------------------------------
      --  5. Implicit TLS (if the endpoint security is Implicit_Tls)
      -----------------------------------------------------------------------
      if Sec = Net.Implicit_Tls then
         if Interrupted (Phase_Implicit_Tls) then
            return;
         end if;
         Force (Sess, SM.Signal_Raised (SM.Sig_Tls_Established));
         declare
            Ctx_T : constant Clocks.Operation_Context :=
              Phase_Ctx (Context, Config.Timeouts.Tls);
            Secured : Conns.Connection_Reference;
            HMeta   : Tls.Tls_Metadata;
            HS      : Tls.Handshake_Status;
         begin
            Backends.Tls_Backend.Establish
              (Conn, Config.Tls_Settings, SNI, Ctx_T, Secured, HMeta, HS);
            if HS /= Tls.Handshake_Ok or else Secured = null then
               Fail (Phase_Implicit_Tls, Handshake_Err (HS));
               return;
            end if;
            Conn      := Secured;
            Sess.Conn := Conn;
            Sess.Meta := HMeta;
            Sess.Has_Tls := True;
         end;
         Emit_Diag (Diag.Tls_Established, Errors.Tls_Phase, "mode", "implicit");
      end if;

      --  Transport is up: signal the machine into the greeting-awaiting state.
      Force (Sess, SM.Signal_Raised (SM.Sig_Connected));

      -----------------------------------------------------------------------
      --  6. Greeting (the 220)
      -----------------------------------------------------------------------
      if Interrupted (Phase_Greeting) then
         return;
      end if;
      declare
         Parser : PR.Reply_Parser :=
           PR.New_Parser (Context.Limits, Config.Mode, Errors.Greeting_Phase);
         RO : Read_Outcome;
      begin
         Read_One_Reply (Conn.all, Parser, RO);
         case RO is
            when Read_Complete =>
               declare
                  Reply : constant PR.Reply := PR.Current_Reply (Parser);
               begin
                  Force (Sess, SM.Reply_Received (PR.Class (Reply)));
                  if PR.Class (Reply) /= PR.Positive_Completion then
                     Fail (Phase_Greeting, Greeting_Err (Reply));
                     return;
                  end if;
                  Emit_Diag
                    (Diag.Greeting_Received, Errors.Greeting_Phase,
                     "code", Img (PR.Code (Reply)));
               end;
            when Read_Malformed =>
               Fail (Phase_Greeting, Malformed_Err (Phase_Greeting));
               return;
            when Read_Closed =>
               Fail (Phase_Greeting, Lost_Err (Phase_Greeting));
               return;
            when Read_Timeout =>
               Fail (Phase_Greeting, Timeout_Err (Phase_Greeting));
               return;
            when Read_Cancel =>
               Fail (Phase_Greeting, Cancel_Err (Phase_Greeting));
               return;
         end case;
      end;

      -----------------------------------------------------------------------
      --  7. EHLO (with the typed identity) -- or the HELO fallback
      -----------------------------------------------------------------------
      if Interrupted (Phase_Ehlo) then
         return;
      end if;
      declare
         ECmd  : constant Cmd.Command :=
           Cmd.Ehlo (Net.Endpoint_Ehlo (Config.Endpoint));
         Wrote : Boolean;
      begin
         if not Cmd.Is_Valid (ECmd) then
            Fail (Phase_Ehlo, Cmd.Error_Of (ECmd));
            return;
         end if;
         Force (Sess, SM.Command_Sent (Cmd.Verb_Ehlo));
         Send_Cmd (Conn.all, ECmd, Wrote);
         if not Wrote then
            Fail (Phase_Ehlo, Write_Err (Phase_Ehlo));
            return;
         end if;
      end;
      declare
         Parser : PR.Reply_Parser :=
           PR.New_Parser
             (Context.Limits, Config.Mode, Errors.Capability_Negotiation_Phase);
         RO      : Read_Outcome;
         Caps_Ok : Boolean;
      begin
         Read_One_Reply (Conn.all, Parser, RO);
         case RO is
            when Read_Malformed =>
               Fail (Phase_Ehlo, Malformed_Err (Phase_Ehlo));
               return;
            when Read_Closed =>
               Fail (Phase_Ehlo, Lost_Err (Phase_Ehlo));
               return;
            when Read_Timeout =>
               Fail (Phase_Ehlo, Timeout_Err (Phase_Ehlo));
               return;
            when Read_Cancel =>
               Fail (Phase_Ehlo, Cancel_Err (Phase_Ehlo));
               return;
            when Read_Complete =>
               null;  --  handled below
         end case;

         declare
            Reply : constant PR.Reply := PR.Current_Reply (Parser);
            Cls   : constant PR.Reply_Class := PR.Class (Reply);
         begin
            Force (Sess, SM.Reply_Received (Cls));

            if Cls = PR.Positive_Completion then
               Parse_Caps (Reply, Post_Tls => (Sec = Net.Implicit_Tls), Ok => Caps_Ok);
               if not Caps_Ok then
                  return;
               end if;

            elsif Cls in PR.Transient_Negative | PR.Permanent_Negative then
               --  EHLO rejected. HELO fallback is opt-in and must never weaken
               --  a TLS or auth requirement.
               if not Config.Allow_Helo_Fallback then
                  Fail (Phase_Ehlo, Ehlo_Err (Reply));
                  return;
               end if;
               if Sec = Net.Starttls
                 and then Config.Starttls_Pol = Tls.Required
               then
                  Fail (Phase_Ehlo,
                        Errors.Make
                          (Errors.Permission_Denied, Errors.Tls_Domain,
                           Errors.Capability_Negotiation_Phase,
                           "smtplib.session.helo-would-skip-required-tls"));
                  return;
               end if;
               if Config.Auto_Authenticate then
                  Fail (Phase_Ehlo,
                        Errors.Make
                          (Errors.Permission_Denied,
                           Errors.Authentication_Domain,
                           Errors.Capability_Negotiation_Phase,
                           "smtplib.session.helo-would-skip-required-auth"));
                  return;
               end if;

               --  Send HELO; extensions are disabled (no capabilities).
               declare
                  HCmd  : constant Cmd.Command :=
                    Cmd.Helo (Net.Endpoint_Ehlo (Config.Endpoint));
                  Wrote : Boolean;
                  HRO   : Read_Outcome;
                  HParser : PR.Reply_Parser :=
                    PR.New_Parser
                      (Context.Limits, Config.Mode,
                       Errors.Capability_Negotiation_Phase);
               begin
                  if not Cmd.Is_Valid (HCmd) then
                     Fail (Phase_Ehlo, Cmd.Error_Of (HCmd));
                     return;
                  end if;
                  Force (Sess, SM.Command_Sent (Cmd.Verb_Helo));
                  Send_Cmd (Conn.all, HCmd, Wrote);
                  if not Wrote then
                     Fail (Phase_Ehlo, Write_Err (Phase_Ehlo));
                     return;
                  end if;
                  Read_One_Reply (Conn.all, HParser, HRO);
                  if HRO /= Read_Complete then
                     Fail (Phase_Ehlo,
                           (case HRO is
                               when Read_Timeout => Timeout_Err (Phase_Ehlo),
                               when Read_Cancel  => Cancel_Err (Phase_Ehlo),
                               when Read_Malformed => Malformed_Err (Phase_Ehlo),
                               when others => Lost_Err (Phase_Ehlo)));
                     return;
                  end if;
                  declare
                     HReply : constant PR.Reply := PR.Current_Reply (HParser);
                     HCls   : constant PR.Reply_Class := PR.Class (HReply);
                  begin
                     Force (Sess, SM.Reply_Received (HCls));
                     if HCls /= PR.Positive_Completion then
                        Fail (Phase_Ehlo, Ehlo_Err (HReply));
                        return;
                     end if;
                     Sess.Cap_Set   := Caps.Empty;
                     Sess.Helo_Used := True;
                     Sess.Notes :=
                       Results.Append
                         (Sess.Notes,
                          Results.Make_Warning
                            (Results.Helo_Fallback_Used,
                             "extension features disabled over HELO"));
                  end;
               end;

            else
               --  A nonstandard EHLO reply desynchronizes: machine is Failed.
               Fail (Phase_Ehlo, Ehlo_Err (Reply));
               return;
            end if;
         end;
      end;
      Emit_Diag
        (Diag.Capabilities_Negotiated, Errors.Capability_Negotiation_Phase,
         "helo_fallback", (if Sess.Helo_Used then "yes" else "no"));

      -----------------------------------------------------------------------
      --  8/9. STARTTLS + post-TLS EHLO (if the endpoint security is Starttls)
      -----------------------------------------------------------------------
      if Sec = Net.Starttls and then not Sess.Helo_Used then
         if Interrupted (Phase_Starttls) then
            return;
         end if;
         declare
            Ctx_S : constant Clocks.Operation_Context :=
              Phase_Ctx (Context, Config.Timeouts.Tls);
            STR : ST.Starttls_Result;
         begin
            ST.Perform
              (Plaintext => Conn,
               Backend   => Backends.Tls_Backend.all,
               Settings  => Config.Tls_Settings,
               Policy    => Config.Starttls_Pol,
               Identity  => Net.Endpoint_Ehlo (Config.Endpoint),
               Hostname  => SNI,
               Pre_Tls   => Sess.Cap_Set,
               Context   => Ctx_S,
               Mode      => Config.Mode,
               Result    => STR);
            Sess.Notes := Merge (Sess.Notes, ST.Warnings (STR));

            case ST.Outcome (STR) is
               when ST.Established =>
                  --  Drive the machine through the STARTTLS + re-EHLO exchange
                  --  the orchestration performed (SMTP-001 sequencing).
                  Force (Sess, SM.Command_Sent (Cmd.Verb_Starttls));
                  Force (Sess, SM.Reply_Received (PR.Positive_Completion));
                  Force (Sess, SM.Signal_Raised (SM.Sig_Tls_Established));
                  Force (Sess, SM.Command_Sent (Cmd.Verb_Ehlo));
                  Force (Sess, SM.Reply_Received (PR.Positive_Completion));
                  Conn         := ST.Secured (STR);
                  Sess.Conn    := Conn;
                  Sess.Cap_Set := ST.Post_Tls_Capabilities (STR);
                  Sess.Meta    := ST.Metadata (STR);
                  Sess.Has_Tls := True;
                  Emit_Diag
                    (Diag.Tls_Established, Errors.Tls_Phase, "mode", "starttls");

               when ST.Skipped_Disabled | ST.Skipped_Not_Advertised =>
                  --  Opportunistic / disabled skip: stay plaintext, reusable.
                  null;

               when others =>
                  --  Fail-closed: Perform already closed the connection.
                  Conn := null;
                  Fail
                    ((if ST.Outcome (STR) = ST.Rehello_Failed
                      then Phase_Post_Tls_Ehlo else Phase_Starttls),
                     ST.Error (STR), Close_It => False);
                  return;
            end case;
         end;
      end if;

      -----------------------------------------------------------------------
      --  10. Optional automatic authentication (ONLY now, after the final
      --      post-TLS EHLO -- invariant SMTP-OPEN-001)
      -----------------------------------------------------------------------
      if Config.Auto_Authenticate then
         if Interrupted (Phase_Authentication) then
            return;
         end if;
         --  SMTP-OPEN-001 structural guard: AUTH is legal only from Ready, the
         --  state reached only after the final EHLO. Reject before any write.
         declare
            Guard : constant SM.Decision :=
              SM.Evaluate (Sess.Mach, SM.Command_Sent (Cmd.Verb_Auth));
         begin
            if not Guard.Accepted then
               Fail (Phase_Authentication, SM.To_Error (Guard.Reason));
               return;
            end if;
         end;
         declare
            Ctx_A : constant Clocks.Operation_Context :=
              Phase_Ctx (Context, Config.Timeouts.Authentication);
            Verified : constant Boolean :=
              Tls.Verification (Sess.Meta) = Tls.Verification_Succeeded;
            AR : Auth.Auth_Result;
         begin
            Auth.Authenticate
              (Conn              => Conn.all,
               Provider          => Backends.Provider.all,
               Server            => Sess.Cap_Set,
               Policy            => Config.Auth_Policy,
               Server_Host       => Host,
               Tls_Active        => Sess.Has_Tls,
               Random            => Backends.Random.all,
               Context           => Ctx_A,
               Tls_Meta          => Sess.Meta,
               Verified_Identity => Verified,
               Mode              => Config.Mode,
               Result            => AR);
            Sess.Notes := Merge (Sess.Notes, Auth.Warnings (AR));

            case Auth.Outcome (AR) is
               when Auth.Authenticated =>
                  Force (Sess, SM.Command_Sent (Cmd.Verb_Auth));
                  Force (Sess, SM.Reply_Received (PR.Positive_Completion));
                  Sess.Authed := True;

               when Auth.No_Authentication =>
                  null;  --  policy chose not to authenticate; nothing written

               when Auth.Rejected =>
                  --  The server rejected the credentials; the exchange is
                  --  synchronized but the requested auth failed: the open fails.
                  Force (Sess, SM.Command_Sent (Cmd.Verb_Auth));
                  Force (Sess, SM.Reply_Received (PR.Permanent_Negative));
                  Fail (Phase_Authentication, Auth.Error (AR));
                  return;

               when Auth.Protocol_Failure =>
                  Force (Sess, SM.Command_Sent (Cmd.Verb_Auth));
                  Force (Sess, SM.Signal_Raised (SM.Sig_Transport_Failed));
                  Fail (Phase_Authentication, Auth.Error (AR));
                  return;

               when others =>
                  --  Tls_Required / Credentials_Unavailable /
                  --  No_Mechanism_Available: nothing was written to the wire.
                  Fail (Phase_Authentication, Auth.Error (AR));
                  return;
            end case;
            Emit_Diag
              (Diag.Authentication_Attempted, Errors.Authentication_Phase,
               "result", (if Sess.Authed then "authenticated" else "skipped"));
         end;
      end if;

      -----------------------------------------------------------------------
      --  11. Ready
      -----------------------------------------------------------------------
      Sess.Conn  := Conn;
      Sess.Reuse := Reusable;
      Result.Opened := True;
      Result.Phase  := Phase_Ready;
      Result.Reuse  := Reusable;
      Result.Notes  := Sess.Notes;
      Emit_Diag
        (Diag.Session_Opened, Errors.Capability_Negotiation_Phase,
         "tls", (if Sess.Has_Tls then "active" else "none"));
   end Open;

   ---------------------------------------------------------------------------
   --  Session operations (section 37)
   ---------------------------------------------------------------------------

   --  Read a reply for an operation and reflect it onto the machine and the
   --  reusability. Shared by Reset and Noop.
   procedure Finish_Operation
     (Sess          : in out Session;
      Outcome       : Read_Outcome;
      Parser        : PR.Reply_Parser;
      Phase         : Errors.Operation_Phase;
      Require_Positive : Boolean;
      Result        : out Operation_Result)
   is
   begin
      case Outcome is
         when Read_Complete =>
            declare
               Reply : constant PR.Reply := PR.Current_Reply (Parser);
               Cls   : constant PR.Reply_Class := PR.Class (Reply);
            begin
               Force (Sess, SM.Reply_Received (Cls));
               if SM.State (Sess.Mach) = SM.Failed then
                  Close_Conn (Sess);
                  Sess.Reuse := Classify
                    (Sess.Mach, (Unexpected_Sequence => True, others => False));
                  Result :=
                    (Ok => False,
                     Err => Errors.Make
                       (Errors.Rejected, Errors.Smtp_Protocol_Domain, Phase,
                        "smtplib.session.operation-rejected"),
                     Reuse => Sess.Reuse, Notes => Sess.Notes);
               elsif Require_Positive and then Cls /= PR.Positive_Completion then
                  Sess.Reuse := Classify (Sess.Mach);
                  Result :=
                    (Ok => False,
                     Err => Errors.Make
                       (Errors.Rejected, Errors.Smtp_Protocol_Domain, Phase,
                        "smtplib.session.operation-rejected"),
                     Reuse => Sess.Reuse, Notes => Sess.Notes);
               else
                  Sess.Reuse := Classify (Sess.Mach);
                  Result :=
                    (Ok => True, Err => Default_Error,
                     Reuse => Sess.Reuse, Notes => Sess.Notes);
               end if;
            end;

         when Read_Malformed =>
            Close_Conn (Sess);
            Sess.Reuse := Must_Reconnect;
            Result :=
              (Ok => False,
               Err => Errors.Make
                 (Errors.Malformed_Input, Errors.Smtp_Protocol_Domain, Phase,
                  "smtplib.session.malformed-reply"),
               Reuse => Must_Reconnect, Notes => Sess.Notes);

         when Read_Closed =>
            Close_Conn (Sess);
            Sess.Reuse := Must_Reconnect;
            Result :=
              (Ok => False,
               Err => Errors.Make
                 (Errors.Unavailable, Errors.Network_Domain, Phase,
                  "smtplib.session.connection-lost",
                  Transient => True, Retryable => True),
               Reuse => Must_Reconnect, Notes => Sess.Notes);

         when Read_Timeout =>
            Close_Conn (Sess);
            Sess.Reuse := Must_Reconnect;
            Result :=
              (Ok => False,
               Err => Errors.Make
                 (Errors.Timeout, Errors.Network_Domain, Phase,
                  "smtplib.session.timeout",
                  Transient => True, Retryable => True),
               Reuse => Must_Reconnect, Notes => Sess.Notes);

         when Read_Cancel =>
            Close_Conn (Sess);
            Sess.Reuse := Must_Reconnect;
            Result :=
              (Ok => False,
               Err => Errors.Make
                 (Errors.Cancelled, Errors.Cancellation_Domain, Phase,
                  "smtplib.session.cancelled"),
               Reuse => Must_Reconnect, Notes => Sess.Notes);
      end case;
   end Finish_Operation;

   procedure Reset
     (Sess    : in out Session;
      Context : Clocks.Operation_Context;
      Result  : out Operation_Result)
   is
      pragma Unreferenced (Context);
      Dec   : SM.Decision;
      Wrote : Boolean;
   begin
      if Sess.Conn = null then
         Result :=
           (Ok => False,
            Err => Errors.Make
              (Errors.Conflict, Errors.Smtp_Protocol_Domain, Errors.Reset_Phase,
               "smtplib.session.not-open"),
            Reuse => Sess.Reuse, Notes => Results.No_Warnings);
         return;
      end if;

      --  SMTP-001: reject RSET from an unsafe state before any wire write.
      Dec := SM.Evaluate (Sess.Mach, SM.Command_Sent (Cmd.Verb_Rset));
      if not Dec.Accepted then
         Result :=
           (Ok => False, Err => SM.To_Error (Dec.Reason),
            Reuse => Sess.Reuse, Notes => Results.No_Warnings);
         return;
      end if;

      Send_Cmd (Sess.Conn.all, Cmd.Rset, Wrote);
      Force (Sess, SM.Command_Sent (Cmd.Verb_Rset));
      if not Wrote then
         Close_Conn (Sess);
         Sess.Reuse := Must_Reconnect;
         Result :=
           (Ok => False,
            Err => Errors.Make
              (Errors.Unavailable, Errors.Network_Domain, Errors.Reset_Phase,
               "smtplib.session.write-failed",
               Transient => True, Retryable => True),
            Reuse => Must_Reconnect, Notes => Sess.Notes);
         return;
      end if;

      declare
         Parser : PR.Reply_Parser :=
           PR.New_Parser (Sess.Limits, Sess.Mode, Errors.Reset_Phase);
         RO : Read_Outcome;
      begin
         Read_One_Reply (Sess.Conn.all, Parser, RO);
         Finish_Operation
           (Sess, RO, Parser, Errors.Reset_Phase,
            Require_Positive => True, Result => Result);
      end;
   end Reset;

   procedure Noop
     (Sess    : in out Session;
      Context : Clocks.Operation_Context;
      Result  : out Operation_Result)
   is
      pragma Unreferenced (Context);
      Dec   : SM.Decision;
      Wrote : Boolean;
   begin
      if Sess.Conn = null then
         Result :=
           (Ok => False,
            Err => Errors.Make
              (Errors.Conflict, Errors.Smtp_Protocol_Domain,
               Errors.Capability_Negotiation_Phase,
               "smtplib.session.not-open"),
            Reuse => Sess.Reuse, Notes => Results.No_Warnings);
         return;
      end if;

      Dec := SM.Evaluate (Sess.Mach, SM.Command_Sent (Cmd.Verb_Noop));
      if not Dec.Accepted then
         Result :=
           (Ok => False, Err => SM.To_Error (Dec.Reason),
            Reuse => Sess.Reuse, Notes => Results.No_Warnings);
         return;
      end if;

      Send_Cmd (Sess.Conn.all, Cmd.Noop, Wrote);
      Force (Sess, SM.Command_Sent (Cmd.Verb_Noop));
      if not Wrote then
         Close_Conn (Sess);
         Sess.Reuse := Must_Reconnect;
         Result :=
           (Ok => False,
            Err => Errors.Make
              (Errors.Unavailable, Errors.Network_Domain,
               Errors.Capability_Negotiation_Phase,
               "smtplib.session.write-failed",
               Transient => True, Retryable => True),
            Reuse => Must_Reconnect, Notes => Sess.Notes);
         return;
      end if;

      declare
         Parser : PR.Reply_Parser :=
           PR.New_Parser
             (Sess.Limits, Sess.Mode, Errors.Capability_Negotiation_Phase);
         RO : Read_Outcome;
      begin
         Read_One_Reply (Sess.Conn.all, Parser, RO);
         Finish_Operation
           (Sess, RO, Parser, Errors.Capability_Negotiation_Phase,
            Require_Positive => False, Result => Result);
      end;
   end Noop;

   procedure Quit
     (Sess    : in out Session;
      Context : Clocks.Operation_Context;
      Result  : out Operation_Result)
   is
      pragma Unreferenced (Context);
      Dec   : SM.Decision;
      Wrote : Boolean;
   begin
      if Sess.Conn = null then
         Close (Sess);
         Result :=
           (Ok => True, Err => Default_Error, Reuse => Closed,
            Notes => Sess.Notes);
         return;
      end if;

      Dec := SM.Evaluate (Sess.Mach, SM.Command_Sent (Cmd.Verb_Quit));
      if Dec.Accepted then
         Send_Cmd (Sess.Conn.all, Cmd.Quit, Wrote);
         Force (Sess, SM.Command_Sent (Cmd.Verb_Quit));
         if Wrote then
            declare
               Parser : PR.Reply_Parser :=
                 PR.New_Parser (Sess.Limits, Sess.Mode, Errors.Quit_Phase);
               RO : Read_Outcome;
            begin
               Read_One_Reply (Sess.Conn.all, Parser, RO);
               if RO = Read_Complete then
                  Force (Sess,
                         SM.Reply_Received
                           (PR.Class (PR.Current_Reply (Parser))));
               end if;
            end;
         end if;
      end if;

      Close (Sess);
      Result :=
        (Ok => True, Err => Default_Error, Reuse => Closed,
         Notes => Sess.Notes);
   end Quit;

   ---------------------------------------------------------------------------
   --  Inspection
   ---------------------------------------------------------------------------

   function Is_Open (Sess : Session) return Boolean is
     (Sess.Conn /= null
      and then SM.State (Sess.Mach) not in SM.Failed | SM.Closed | SM.Init);

   function Coarse_State (Sess : Session) return SM.Session_State is
     (SM.Coarse (Sess.Mach));

   function Capabilities (Sess : Session) return Caps.Capability_Set is
     (Sess.Cap_Set);

   function Tls_Active (Sess : Session) return Boolean is (Sess.Has_Tls);

   function Tls_Metadata (Sess : Session) return Smtplib.Tls.Tls_Metadata is
     (Sess.Meta);

   function Is_Authenticated (Sess : Session) return Boolean is (Sess.Authed);

   function Used_Helo_Fallback (Sess : Session) return Boolean is
     (Sess.Helo_Used);

   function Server_Host (Sess : Session) return String is
     (Net.Host_Image (Net.Endpoint_Host (Sess.Endpoint)));

   function Reusability (Sess : Session) return Session_Reusability is
     (Sess.Reuse);

   function Warnings (Sess : Session) return Results.Warning_List is
     (Sess.Notes);

   function Connection (Sess : Session) return Conns.Connection_Reference is
     (Sess.Conn);

end Smtplib.Sessions;
