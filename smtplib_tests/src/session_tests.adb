with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Authentication;
with Smtplib.Capabilities;
with Smtplib.Errors;
with Smtplib.Extensions;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Connectors;
with Smtplib.Network.Resolution;
with Smtplib.Protocol.Commands;
with Smtplib.Protocol.State_Machine;
with Smtplib.Protocol_Replies;
with Smtplib.Proxies;
with Smtplib.Results;
with Smtplib.Sessions;
with Smtplib.Tls;

with Scripted_Servers;
with Tls_Doubles;

package body Session_Tests is

   use Smtplib;
   package Auth renames Smtplib.Authentication;
   package Caps renames Smtplib.Capabilities;
   package Clk renames Smtplib.Network.Clocks;
   package Cmd renames Smtplib.Protocol.Commands;
   package Conns renames Smtplib.Network.Connections;
   package Connectors renames Smtplib.Network.Connectors;
   package Errors renames Smtplib.Errors;
   package Net renames Smtplib.Network;
   package PR renames Smtplib.Protocol_Replies;
   package Proxies renames Smtplib.Proxies;
   package Res renames Smtplib.Network.Resolution;
   package Results renames Smtplib.Results;
   package SM renames Smtplib.Protocol.State_Machine;
   package Sess renames Smtplib.Sessions;
   package Tls renames Smtplib.Tls;
   package SS renames Scripted_Servers;
   package TD renames Tls_Doubles;

   use type Connectors.Connect_Status;
   use type Errors.Error_Kind;
   use type Results.Warning_Kind;
   use type Sess.Open_Phase;
   use type SM.Session_State;
   use type SS.Script;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   ---------------------------------------------------------------------------
   --  Doubles
   ---------------------------------------------------------------------------

   --  A resolver that returns one loopback address, or a scripted failure.
   type Fixed_Resolver is limited new Res.Resolver with record
      Fail   : Boolean := False;
      Status : Res.Resolve_Status := Res.Resolve_Failed;
      Empty  : Boolean := False;
   end record;

   overriding procedure Resolve
     (This       : in out Fixed_Resolver;
      Host       : Net.Host_Name;
      Preference : Net.Family_Preference;
      Context    : Clk.Operation_Context;
      Addresses  : out Res.Resolved_Addresses;
      Status     : out Res.Resolve_Status)
   is
      pragma Unreferenced (Host, Preference, Context);
   begin
      Addresses := Res.Empty_Addresses;
      if This.Fail then
         Status := This.Status;
         return;
      end if;
      if not This.Empty then
         Addresses :=
           Res.Append (Addresses, Net.Make_IPv4_Address (127, 0, 0, 1, 25));
      end if;
      Status := Res.Resolved;
   end Resolve;

   --  A connector that hands back a fixed connection reference, or refuses.
   type Fixed_Connector is limited new Connectors.Connector with record
      Conn : Conns.Connection_Reference := null;
      Fail : Boolean := False;
   end record;

   overriding procedure Connect
     (This          : in out Fixed_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status)
   is
      pragma Unreferenced (Target, Endpoint_Info, Context);
   begin
      if This.Fail then
         Conn := null;
         Status := Connectors.Connect_Refused;
      else
         Conn := This.Conn;
         Status := Connectors.Connected;
      end if;
   end Connect;

   --  A provider supplying a fixed username/password.
   type Pw_Provider is limited new Auth.Credential_Provider with null record;

   overriding procedure Provide
     (Provider : in out Pw_Provider;
      Request  : Auth.Credential_Request;
      Cred     : in out Auth.Credentials;
      Status   : out Auth.Provision_Status)
   is
      pragma Unreferenced (Provider, Request);
   begin
      Auth.Set_Username (Cred, "test");
      Auth.Set_Password (Cred, "secret");
      Status := Auth.Credentials_Provided;
   end Provide;

   --  A deterministic random source (unused by the PLAIN engine path).
   type Zero_Random is limited new Smtplib.Extensions.Random_Source with
     null record;

   overriding procedure Fill
     (Source : in out Zero_Random; Buffer : out Octet_Array)
   is
      pragma Unreferenced (Source);
   begin
      Buffer := [others => 0];
   end Fill;

   ---------------------------------------------------------------------------
   --  Fixtures
   ---------------------------------------------------------------------------

   function Endpoint
     (Security : Net.Connection_Security;
      Port     : Port_Number := 25) return Net.Endpoint is
     (Net.Make_Endpoint
        ("mail.example.com", Port, Security, "client.example",
         "mail.example.com"));

   --  A pre-TLS EHLO that advertises STARTTLS + SIZE (but not AUTH).
   Pre_Tls_Ehlo : constant String :=
     SS.Cont (250, "mail.example.com Hello")
     & SS.Cont (250, "STARTTLS")
     & SS.Line (250, "SIZE 1000000");

   --  A post-TLS EHLO that advertises AUTH (but not STARTTLS).
   Post_Tls_Ehlo : constant String :=
     SS.Cont (250, "mail.example.com Hello")
     & SS.Cont (250, "AUTH PLAIN LOGIN")
     & SS.Line (250, "8BITMIME");

   --  Whether a warning list carries a given kind.
   function Has_Warning
     (List : Results.Warning_List; Kind : Results.Warning_Kind) return Boolean is
   begin
      for I in 1 .. Results.Length (List) loop
         if Results.Kind (Results.Element (List, I)) = Kind then
            return True;
         end if;
      end loop;
      return False;
   end Has_Warning;

   ---------------------------------------------------------------------------
   --  SMTP-OPEN-001: full plaintext open (220 -> EHLO 250 -> ready) + history
   ---------------------------------------------------------------------------

   procedure Test_Plaintext_Open (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ESMTP ready"))
        & SS.On_Command
            (SS.Prefix ("EHLO"),
             SS.Cont (250, "mail.example.com Hello")
             & SS.Line (250, "SIZE 1000000"));
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (Sess     => S,
         Config   => Sess.Make_Config (Endpoint (Net.Plaintext)),
         Backends => Sess.Make_Backends (Rslv'Access, Cnr'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (Sess.Is_Open (Open_R), "plaintext open succeeds");
      Assert (Sess.Reached_Phase (Open_R) = Sess.Phase_Ready, "reached ready phase");
      Assert (Sess.Is_Open (S), "session is open");
      Assert (Sess.Coarse_State (S) = SM.Session_Ready, "coarse state is ready");
      Assert (Sess.Reusability (S) = Reusable, "a fresh session is reusable");
      Assert (not Sess.Tls_Active (S), "plaintext: TLS not active");
      Assert
        (Caps.Supports (Sess.Capabilities (S), Caps.Cap_Size),
         "SIZE capability parsed");
      --  Connection-attempt history is populated.
      Assert (Sess.Attempt_Count (Open_R) = 1, "one connection attempt recorded");
      Assert
        (Sess.Attempt_Status (Open_R, 1) = Connectors.Connected,
         "the recorded attempt connected");
   end Test_Plaintext_Open;

   ---------------------------------------------------------------------------
   --  SMTP-OPEN-002: implicit-TLS open
   ---------------------------------------------------------------------------

   procedure Test_Implicit_Tls_Open (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Bk   : aliased TD.Scripted_Tls_Backend;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Meta : constant Tls.Tls_Metadata :=
        Tls.Make_Metadata (Tls.Tls_1_3, Cipher => "TLS_AES_128_GCM_SHA256");
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ESMTP ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Post_Tls_Ehlo);
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      TD.Configure (Bk, TD.As_Reference (C'Access), TD.Succeed, Meta);
      Sess.Open
        (Sess     => S,
         Config   => Sess.Make_Config (Endpoint (Net.Implicit_Tls, 465)),
         Backends =>
           Sess.Make_Backends (Rslv'Access, Cnr'Access, Bk'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (Sess.Is_Open (Open_R), "implicit-TLS open succeeds");
      Assert (Sess.Tls_Active (S), "TLS active after implicit handshake");
      Assert (TD.Was_Invoked (Bk), "TLS backend was invoked");
      Assert
        (Caps.Is_Post_Tls (Sess.Capabilities (S)),
         "capabilities flagged post-TLS");
      Assert
        (Caps.Supports (Sess.Capabilities (S), Caps.Cap_Auth),
         "AUTH advertised over the encrypted channel");
   end Test_Implicit_Tls_Open;

   ---------------------------------------------------------------------------
   --  SMTP-OPEN-003: STARTTLS open -- post-TLS caps used (AUTH present,
   --  STARTTLS gone), fresh generation
   ---------------------------------------------------------------------------

   procedure Test_Starttls_Open (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Bk   : aliased TD.Scripted_Tls_Backend;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ESMTP ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Pre_Tls_Ehlo)
        & SS.On_Command (SS.Prefix ("STARTTLS"), SS.Line (220, "Go ahead"))
        & SS.On_Command (SS.Prefix ("EHLO"), Post_Tls_Ehlo);
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      TD.Configure (Bk, TD.As_Reference (C'Access), TD.Succeed,
                    Tls.Make_Metadata (Tls.Tls_1_2, Cipher => "ECDHE"));
      Sess.Open
        (Sess     => S,
         Config   =>
           Sess.Make_Config
             (Endpoint (Net.Starttls, 587), Starttls => Tls.Required),
         Backends =>
           Sess.Make_Backends (Rslv'Access, Cnr'Access, Bk'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (Sess.Is_Open (Open_R), "STARTTLS open succeeds");
      Assert (Sess.Tls_Active (S), "TLS active after STARTTLS");
      Assert
        (Caps.Is_Post_Tls (Sess.Capabilities (S)),
         "post-TLS capability snapshot in use");
      Assert
        (Caps.Supports (Sess.Capabilities (S), Caps.Cap_Auth),
         "post-TLS-only AUTH present");
      Assert
        (not Caps.Supports (Sess.Capabilities (S), Caps.Cap_Starttls),
         "pre-TLS STARTTLS discarded");
      Assert (not Sess.Is_Authenticated (S), "no auth without auto-auth");
   end Test_Starttls_Open;

   ---------------------------------------------------------------------------
   --  SMTP-OPEN-001 (auth): auto-auth open -- AUTH runs only after the final
   --  post-TLS EHLO, and succeeds on 235
   ---------------------------------------------------------------------------

   procedure Test_Auto_Auth_Open (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Bk   : aliased TD.Scripted_Tls_Backend;
      Prov : aliased Pw_Provider;
      Rnd  : aliased Zero_Random;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ESMTP ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Pre_Tls_Ehlo)
        & SS.On_Command (SS.Prefix ("STARTTLS"), SS.Line (220, "Go ahead"))
        & SS.On_Command
            (SS.Prefix ("EHLO"),
             SS.Cont (250, "mail.example.com Hello")
             & SS.Line (250, "AUTH PLAIN"))
        & SS.On_Command
            (SS.Prefix ("AUTH PLAIN"),
             SS.Line (235, "2.7.0 Authentication successful"));
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      TD.Configure (Bk, TD.As_Reference (C'Access), TD.Succeed,
                    Tls.Make_Metadata (Tls.Tls_1_2, Cipher => "ECDHE"));
      Sess.Open
        (Sess     => S,
         Config   =>
           Sess.Make_Config
             (Endpoint (Net.Starttls, 587),
              Starttls          => Tls.Required,
              Auto_Authenticate => True),
         Backends =>
           Sess.Make_Backends
             (Rslv'Access, Cnr'Access, Bk'Access, Prov'Access, Rnd'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (Sess.Is_Open (Open_R), "auto-auth open succeeds");
      Assert (Sess.Is_Authenticated (S), "session authenticated after 235");
      Assert (Sess.Tls_Active (S), "auth happened over TLS (AUTH-001)");
      Assert
        (SS.Auth_Response_Count (C) = 0,
         "PLAIN sent its credential on the AUTH line (no extra rounds)");
   end Test_Auto_Auth_Open;

   ---------------------------------------------------------------------------
   --  SMTP-OPEN-005: a 421 greeting fails at the greeting phase, not reusable
   ---------------------------------------------------------------------------

   procedure Test_Greeting_421 (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (421, "Service not available, closing channel"))
        & SS.On_Command (SS.Prefix ("EHLO"), SS.Line (250, "unreachable"));
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (Sess     => S,
         Config   => Sess.Make_Config (Endpoint (Net.Plaintext)),
         Backends => Sess.Make_Backends (Rslv'Access, Cnr'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (not Sess.Is_Open (Open_R), "421 greeting fails the open");
      Assert
        (Sess.Reached_Phase (Open_R) = Sess.Phase_Greeting,
         "failure attributed to the greeting phase");
      Assert (Errors.Is_Transient (Sess.Error (Open_R)), "421 is transient");
      Assert
        (Sess.Reusability (Open_R) = Must_Reconnect,
         "a failed greeting requires a reconnect");
      Assert (not Sess.Is_Open (S), "session not open");
      --  The EHLO step was never reached: no command after a 421 greeting.
      Assert (SS.Steps_Remaining (C) = 1, "no EHLO after a 421 greeting");
   end Test_Greeting_421;

   ---------------------------------------------------------------------------
   --  SMTP-OPEN-006: a 500 EHLO fails at the EHLO phase
   ---------------------------------------------------------------------------

   procedure Test_Ehlo_500 (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ESMTP ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), SS.Line (500, "command unrecognized"));
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (Sess     => S,
         Config   => Sess.Make_Config (Endpoint (Net.Plaintext)),
         Backends => Sess.Make_Backends (Rslv'Access, Cnr'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (not Sess.Is_Open (Open_R), "500 EHLO fails the open");
      Assert
        (Sess.Reached_Phase (Open_R) = Sess.Phase_Ehlo,
         "failure attributed to the EHLO phase");
      Assert (not Sess.Is_Open (S), "session not open");
   end Test_Ehlo_500;

   ---------------------------------------------------------------------------
   --  SMTP-OPEN-007: mid-open cancellation at the greeting phase fails there
   --  and leaves the session not reusable
   ---------------------------------------------------------------------------

   procedure Test_Open_Cancelled (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
   begin
      --  Greeting never arrives; the connection is cancelled, so the greeting
      --  read reports a cancellation at exactly the greeting phase.
      SS.Open (C, SS.Empty_Script);
      SS.Cancel (C);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (Sess     => S,
         Config   => Sess.Make_Config (Endpoint (Net.Plaintext)),
         Backends => Sess.Make_Backends (Rslv'Access, Cnr'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (not Sess.Is_Open (Open_R), "cancelled open does not succeed");
      Assert
        (Sess.Reached_Phase (Open_R) = Sess.Phase_Greeting,
         "cancellation attributed to the greeting phase");
      Assert
        (Sess.Reusability (Open_R) = Must_Reconnect,
         "a cancelled open is not reusable");
   end Test_Open_Cancelled;

   ---------------------------------------------------------------------------
   --  SMTP-OPEN-008: opt-in HELO fallback warns and disables extensions
   ---------------------------------------------------------------------------

   procedure Test_Helo_Fallback (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "old.example.com ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), SS.Line (502, "not implemented"))
        & SS.On_Command (SS.Prefix ("HELO"), SS.Line (250, "old.example.com"));
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (Sess     => S,
         Config   =>
           Sess.Make_Config
             (Endpoint (Net.Plaintext), Allow_Helo_Fallback => True),
         Backends => Sess.Make_Backends (Rslv'Access, Cnr'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (Sess.Is_Open (Open_R), "HELO fallback opens the session");
      Assert (Sess.Used_Helo_Fallback (S), "HELO fallback recorded");
      Assert
        (Caps.Entry_Count (Sess.Capabilities (S)) = 0,
         "extensions disabled over HELO (no capabilities)");
      Assert
        (Has_Warning (Sess.Warnings (S), Results.Helo_Fallback_Used),
         "a Helo_Fallback_Used warning is emitted");
   end Test_Helo_Fallback;

   ---------------------------------------------------------------------------
   --  SMTP-OPEN-009: a TLS-required config refuses to proceed over HELO-only
   ---------------------------------------------------------------------------

   procedure Test_Helo_Refused_When_Tls_Required (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Bk   : aliased TD.Scripted_Tls_Backend;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "old.example.com ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), SS.Line (502, "not implemented"))
        & SS.On_Command (SS.Prefix ("HELO"), SS.Line (250, "should-not-happen"));
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      TD.Configure (Bk, TD.As_Reference (C'Access), TD.Succeed);
      Sess.Open
        (Sess     => S,
         Config   =>
           Sess.Make_Config
             (Endpoint (Net.Starttls, 587),
              Starttls            => Tls.Required,
              Allow_Helo_Fallback => True),
         Backends =>
           Sess.Make_Backends (Rslv'Access, Cnr'Access, Bk'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (not Sess.Is_Open (Open_R), "TLS-required refuses HELO-only");
      Assert
        (Sess.Reached_Phase (Open_R) = Sess.Phase_Ehlo, "failure at the EHLO phase");
      Assert
        (Errors.Kind (Sess.Error (Open_R)) = Errors.Permission_Denied,
         "the refusal is a permission-denied error");
      --  The HELO step was never reached: no HELO was sent.
      Assert (SS.Steps_Remaining (C) = 1, "no HELO issued");
   end Test_Helo_Refused_When_Tls_Required;

   ---------------------------------------------------------------------------
   --  SMTP-OPEN-010: proxy open (HTTP CONNECT then SMTP)
   ---------------------------------------------------------------------------

   procedure Test_Proxy_Open (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak ("HTTP/1.1 200 Connection established" & CRLF & CRLF)
        & SS.Speak (SS.Line (220, "mail.example.com ESMTP ready"))
        & SS.On_Command
            (SS.Prefix ("EHLO"),
             SS.Cont (250, "mail.example.com Hello")
             & SS.Line (250, "8BITMIME"));
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (Sess     => S,
         Config   =>
           Sess.Make_Config
             (Endpoint (Net.Plaintext),
              Proxy =>
                Proxies.Make_Proxy_Settings
                  (Proxies.Http_Connect, "proxy.example", 8_080)),
         Backends => Sess.Make_Backends (Rslv'Access, Cnr'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (Sess.Is_Open (Open_R), "proxy CONNECT then SMTP opens the session");
      Assert (Sess.Is_Open (S), "session is open through the proxy tunnel");
   end Test_Proxy_Open;

   ---------------------------------------------------------------------------
   --  SMTP-OPEN-011: a refused connect fails at racing; history is populated
   ---------------------------------------------------------------------------

   procedure Test_Connect_Refused (T : in out Fixture) is
      pragma Unreferenced (T);
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector := (Connectors.Connector with
        Conn => null, Fail => True);
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
   begin
      Sess.Open
        (Sess     => S,
         Config   => Sess.Make_Config (Endpoint (Net.Plaintext)),
         Backends => Sess.Make_Backends (Rslv'Access, Cnr'Access),
         Context  => Ctx,
         Result   => Open_R);

      Assert (not Sess.Is_Open (Open_R), "a refused connect fails the open");
      Assert
        (Sess.Reached_Phase (Open_R) = Sess.Phase_Racing,
         "failure attributed to the racing phase");
      Assert (Sess.Attempt_Count (Open_R) = 1, "one attempt was recorded");
      Assert
        (Sess.Attempt_Status (Open_R, 1) = Connectors.Connect_Refused,
         "the recorded attempt was refused");
   end Test_Connect_Refused;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-001: RSET returns the session to ready
   ---------------------------------------------------------------------------

   procedure Test_Reset (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Op   : Sess.Operation_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ESMTP ready"))
        & SS.On_Command
            (SS.Prefix ("EHLO"),
             SS.Cont (250, "mail.example.com Hello") & SS.Line (250, "8BITMIME"))
        & SS.On_Command (SS.Prefix ("RSET"), SS.Line (250, "2.0.0 Flushed"));
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (S, Sess.Make_Config (Endpoint (Net.Plaintext)),
         Sess.Make_Backends (Rslv'Access, Cnr'Access), Ctx, Open_R);
      Assert (Sess.Is_Open (Open_R), "session opened");

      Sess.Reset (S, Ctx, Op);
      Assert (Sess.Is_Success (Op), "RSET succeeds");
      Assert (Sess.Coarse_State (S) = SM.Session_Ready, "back to ready after RSET");
      Assert (Sess.Reusability (Op) = Reusable, "reusable after a clean RSET");
   end Test_Reset;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-002: QUIT closes the session
   ---------------------------------------------------------------------------

   procedure Test_Quit (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Op   : Sess.Operation_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ESMTP ready"))
        & SS.On_Command
            (SS.Prefix ("EHLO"),
             SS.Cont (250, "mail.example.com Hello") & SS.Line (250, "8BITMIME"))
        & SS.On_Command (SS.Prefix ("QUIT"), SS.Line (221, "2.0.0 Bye"));
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (S, Sess.Make_Config (Endpoint (Net.Plaintext)),
         Sess.Make_Backends (Rslv'Access, Cnr'Access), Ctx, Open_R);
      Assert (Sess.Is_Open (Open_R), "session opened");

      Sess.Quit (S, Ctx, Op);
      Assert (Sess.Is_Success (Op), "QUIT succeeds");
      Assert (Sess.Reusability (Op) = Closed, "closed after QUIT");
      Assert (not Sess.Is_Open (S), "session no longer open");
      Assert (SS.Is_Closed (C), "underlying connection closed");
   end Test_Quit;

   ---------------------------------------------------------------------------
   --  SMTP-STATE-003: NOOP round-trips on an open session
   ---------------------------------------------------------------------------

   procedure Test_Noop (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Op   : Sess.Operation_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ESMTP ready"))
        & SS.On_Command
            (SS.Prefix ("EHLO"),
             SS.Cont (250, "mail.example.com Hello") & SS.Line (250, "8BITMIME"))
        & SS.On_Command (SS.Prefix ("NOOP"), SS.Line (250, "2.0.0 OK"));
   begin
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (S, Sess.Make_Config (Endpoint (Net.Plaintext)),
         Sess.Make_Backends (Rslv'Access, Cnr'Access), Ctx, Open_R);
      Assert (Sess.Is_Open (Open_R), "session opened");

      Sess.Noop (S, Ctx, Op);
      Assert (Sess.Is_Success (Op), "NOOP succeeds");
      Assert (Sess.Coarse_State (S) = SM.Session_Ready, "still ready after NOOP");
   end Test_Noop;

   ---------------------------------------------------------------------------
   --  Reuse-classification helpers
   ---------------------------------------------------------------------------

   procedure Step (M : in out SM.Machine; Ev : SM.Client_Event) is
      Accepted : Boolean;
      Reason   : SM.Reject_Reason;
   begin
      SM.Step (M, Ev, Accepted, Reason);
      Assert (Accepted, "test machine step must be legal");
   end Step;

   --  A synchronized machine in the Ready state.
   function Ready_Machine return SM.Machine is
      M : SM.Machine := SM.Initial;
   begin
      Step (M, SM.Signal_Raised (SM.Sig_Resolving));
      Step (M, SM.Signal_Raised (SM.Sig_Connecting));
      Step (M, SM.Signal_Raised (SM.Sig_Connected));
      Step (M, SM.Reply_Received (PR.Positive_Completion));  --  greeting
      Step (M, SM.Command_Sent (Cmd.Verb_Ehlo));
      Step (M, SM.Reply_Received (PR.Positive_Completion));  --  EHLO ok
      return M;
   end Ready_Machine;

   --  A synchronized machine with an accepted MAIL (transaction open).
   function Mail_Machine return SM.Machine is
      M : SM.Machine := Ready_Machine;
   begin
      Step (M, SM.Command_Sent (Cmd.Verb_Mail));
      Step (M, SM.Reply_Received (PR.Positive_Completion));  --  sender accepted
      return M;
   end Mail_Machine;

   ---------------------------------------------------------------------------
   --  SMTP-REUSE-001: a clean session is Reusable/Reusable_After_Reset, but
   --  ANY uncertainty downgrades to Must_Reconnect -- NEVER Reusable
   ---------------------------------------------------------------------------

   procedure Test_Reuse_Classification (T : in out Fixture) is
      pragma Unreferenced (T);
      Ready : constant SM.Machine := Ready_Machine;
      Mail  : constant SM.Machine := Mail_Machine;
   begin
      --  Clean cases.
      Assert
        (Sess.Classify (Ready) = Reusable,
         "a clean, synchronized Ready session is Reusable");
      Assert
        (Sess.Classify (Mail) = Reusable_After_Reset,
         "a synchronized open transaction is Reusable_After_Reset");

      --  Every concern forces Must_Reconnect and is NEVER Reusable.
      declare
         type Signal_Case is record
            Name   : access constant String;
            Signal : Sess.Reuse_Signal;
         end record;
         Malformed : aliased constant String := "malformed reply";
         Unexpected : aliased constant String := "unexpected sequence";
         Tls_Fail  : aliased constant String := "TLS failure";
         Lost      : aliased constant String := "connection lost";
         Timeout   : aliased constant String := "uncertain timeout";
         Content   : aliased constant String := "content cancellation";
         S421      : aliased constant String := "server 421";
         Unknown   : aliased constant String := "unknown acceptance";
         Cases : constant array (1 .. 8) of Signal_Case :=
           [(Malformed'Access, (Malformed_Reply => True, others => False)),
            (Unexpected'Access, (Unexpected_Sequence => True, others => False)),
            (Tls_Fail'Access, (Tls_Failure => True, others => False)),
            (Lost'Access, (Connection_Lost => True, others => False)),
            (Timeout'Access, (Uncertain_Timeout => True, others => False)),
            (Content'Access, (Content_Cancelled => True, others => False)),
            (S421'Access, (Server_421 => True, others => False)),
            (Unknown'Access, (Unknown_Acceptance => True, others => False))];
      begin
         for K of Cases loop
            Assert
              (Sess.Classify (Ready, K.Signal) = Must_Reconnect,
               "concern forces Must_Reconnect: " & K.Name.all);
            Assert
              (Sess.Classify (Ready, K.Signal) /= Reusable,
               "SMTP-REUSE-001: never Reusable under " & K.Name.all);
            --  Even a transaction-open (otherwise Reusable_After_Reset) session
            --  is never reusable under a concern.
            Assert
              (Sess.Classify (Mail, K.Signal) = Must_Reconnect,
               "concern downgrades an open transaction: " & K.Name.all);
         end loop;
      end;
   end Test_Reuse_Classification;

   ---------------------------------------------------------------------------
   --  SMTP-REUSE-002: an outstanding reply (awaiting) is never Reusable, and a
   --  malformed operation reply desynchronizes the live session
   ---------------------------------------------------------------------------

   procedure Test_Reuse_Awaiting_And_Malformed (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Fixed_Connector;
      Ctx  : Clk.Operation_Context;
      S    : Sess.Session;
      Open_R  : Sess.Open_Result;
      Op   : Sess.Operation_Result;
      Await : SM.Machine := Ready_Machine;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ESMTP ready"))
        & SS.On_Command
            (SS.Prefix ("EHLO"),
             SS.Cont (250, "mail.example.com Hello") & SS.Line (250, "8BITMIME"))
        --  A garbage RSET reply the parser cannot make sense of.
        & SS.On_Command (SS.Prefix ("RSET"), "garbage without a code" & CRLF);
   begin
      --  A command sent but not yet answered: never Reusable.
      Step (Await, SM.Command_Sent (Cmd.Verb_Noop));
      Assert
        (Sess.Classify (Await) = Must_Reconnect,
         "an outstanding reply is never Reusable");

      --  A malformed reply to an operation desynchronizes the live session.
      SS.Open (C, Script);
      Cnr.Conn := TD.As_Reference (C'Access);
      Sess.Open
        (S, Sess.Make_Config (Endpoint (Net.Plaintext)),
         Sess.Make_Backends (Rslv'Access, Cnr'Access), Ctx, Open_R);
      Assert (Sess.Is_Open (Open_R), "session opened");

      Sess.Reset (S, Ctx, Op);
      Assert (not Sess.Is_Success (Op), "a malformed RSET reply fails");
      Assert
        (Sess.Reusability (Op) = Must_Reconnect,
         "SMTP-REUSE-001: a desynchronized session must reconnect");
      Assert (not Sess.Is_Open (S), "the desynchronized session is closed");
   end Test_Reuse_Awaiting_And_Malformed;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("SMTP-OPEN-001: full plaintext open + history",
         Test_Plaintext_Open'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-OPEN-002: implicit-TLS open",
         Test_Implicit_Tls_Open'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-OPEN-003: STARTTLS open uses post-TLS caps",
         Test_Starttls_Open'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-OPEN-004: auto-auth only after post-TLS EHLO",
         Test_Auto_Auth_Open'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-OPEN-005: 421 greeting fails at greeting phase",
         Test_Greeting_421'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-OPEN-006: 500 EHLO fails at EHLO phase",
         Test_Ehlo_500'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-OPEN-007: mid-open cancellation at greeting",
         Test_Open_Cancelled'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-OPEN-008: HELO fallback warns + disables ext",
         Test_Helo_Fallback'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-OPEN-009: TLS-required refuses HELO-only",
         Test_Helo_Refused_When_Tls_Required'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-OPEN-010: proxy open (CONNECT then SMTP)",
         Test_Proxy_Open'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-OPEN-011: refused connect fails at racing",
         Test_Connect_Refused'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-STATE-001: RSET returns to ready",
         Test_Reset'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-STATE-002: QUIT closes the session",
         Test_Quit'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-STATE-003: NOOP round-trips",
         Test_Noop'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REUSE-001: never Reusable when uncertain",
         Test_Reuse_Classification'Access));
      Suite.Add_Test
        (Caller.Create ("SMTP-REUSE-002: awaiting/malformed must reconnect",
         Test_Reuse_Awaiting_And_Malformed'Access));
   end Add_Tests;

end Session_Tests;
