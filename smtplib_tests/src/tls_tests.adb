with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Capabilities;
with Smtplib.Errors;
with Smtplib.Limits;
with Smtplib.Network;
with Smtplib.Network.Connections;
with Smtplib.Protocol_Replies;
with Smtplib.Unsafe;
with Smtplib.Tls;
with Smtplib.Tls.Unsafe;
with Smtplib.Tls.Starttls;

with Scripted_Servers;
with Tls_Doubles;

package body Tls_Tests is

   use Smtplib;
   package Caps renames Smtplib.Capabilities;
   package Conns renames Smtplib.Network.Connections;
   package Net renames Smtplib.Network;
   package R renames Smtplib.Protocol_Replies;
   package SS renames Scripted_Servers;
   package Tls renames Smtplib.Tls;
   package ST renames Smtplib.Tls.Starttls;
   package TD renames Tls_Doubles;

   use type Tls.Verification_Result;
   use type Tls.Channel_Binding_Kind;
   use type Tls.Tls_Version;
   use type Tls.Trust_Source;
   use type Net.Connection_Security;
   use type ST.Starttls_Outcome;
   use type Errors.Error_Kind;
   use type Errors.Error_Domain;
   use type Caps.Generation_Number;
   use type Tls.Handshake_Status;
   use type Smtplib.Unsafe.Unsafe_Choice_Set;
   use type Conns.Connection_Reference;
   use type SS.Script;

   Def : constant Smtplib.Limits.Resource_Limits :=
     Smtplib.Limits.Conservative_Defaults;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   --  Parse a complete EHLO reply out of a canned response string.
   function Make_Reply (Text : String) return R.Reply is
      P        : R.Reply_Parser := R.New_Parser (Def);
      Consumed : Natural;
   begin
      R.Feed (P, Bytes (Text), Consumed);
      return R.Current_Reply (P);
   end Make_Reply;

   --  The pre-TLS capability snapshot: a server that advertises STARTTLS and
   --  SIZE but NOT AUTH (AUTH is what appears only after the upgrade).
   function Pre_Tls_Caps return Caps.Capability_Set is
      Reply : constant R.Reply :=
        Make_Reply
          ("250-mail.example.com Hello" & CRLF
           & "250-STARTTLS" & CRLF
           & "250 SIZE 1000000" & CRLF);
      PO : constant Caps.Parse_Outcome :=
        Caps.Parse (Reply, Def, R.Strict, Post_Tls => False, Generation => 1);
   begin
      return Caps.Snapshot (PO);
   end Pre_Tls_Caps;

   Identity : constant Net.Ehlo_Identity :=
     Net.To_Ehlo_Identity ("client.example");

   Settings : constant Tls.Tls_Settings := Tls.Make_Settings;

   ---------------------------------------------------------------------------
   --  TLS-VERIFY-001: the safe defaults verify peer + hostname, min TLS 1.2,
   --  system trust, and record no unsafe choice.
   ---------------------------------------------------------------------------

   procedure Test_Default_Settings (T : in out Fixture) is
      pragma Unreferenced (T);
      S : constant Tls.Tls_Settings := Tls.Make_Settings;
   begin
      Assert (Tls.Verifies_Peer (S), "peer verification on by default");
      Assert (Tls.Verifies_Hostname (S), "hostname verification on by default");
      Assert (Tls.Min_Version (S) = Tls.Tls_1_2, "min version TLS 1.2");
      Assert (Tls.Trust (S) = Tls.System_Trust, "system trust by default");
      Assert
        (Tls.Unsafe_Choices (S) = Smtplib.Unsafe.No_Unsafe_Choices,
         "no unsafe choice recorded");
   end Test_Default_Settings;

   ---------------------------------------------------------------------------
   --  TLS-VERIFY-002: the unsafe constructor disables verification AND records
   --  the Tls_Without_Verification choice traceably.
   ---------------------------------------------------------------------------

   procedure Test_Unsafe_No_Verify (T : in out Fixture) is
      pragma Unreferenced (T);
      S : constant Tls.Tls_Settings :=
        Tls.Unsafe.Settings_Without_Verification;
   begin
      Assert (not Tls.Verifies_Peer (S), "peer verification disabled");
      Assert (not Tls.Verifies_Hostname (S), "hostname verification disabled");
      Assert
        (Tls.Unsafe_Choices (S) (Smtplib.Unsafe.Tls_Without_Verification),
         "Tls_Without_Verification recorded");
   end Test_Unsafe_No_Verify;

   ---------------------------------------------------------------------------
   --  TLS-STARTTLS-001: implicit-TLS setup exercised at the backend seam, and
   --  the handshake metadata (version, cipher, channel binding) is carried.
   ---------------------------------------------------------------------------

   procedure Test_Implicit_Tls_Seam (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : aliased SS.Scripted_Connection;
      Bk  : TD.Scripted_Tls_Backend;
      Imp : constant Tls.Tls_Settings :=
        Tls.Make_Settings (Security => Net.Implicit_Tls);
      Meta : constant Tls.Tls_Metadata :=
        Tls.Make_Metadata
          (Negotiated_Version => Tls.Tls_1_3,
           Cipher             => "TLS_AES_128_GCM_SHA256",
           Subject            => "CN=mail.example.com",
           Verification       => Tls.Verification_Succeeded,
           Binding_Kind       => Tls.Tls_Exporter,
           Binding_Data       => [1, 2, 3, 4, 5, 6, 7, 8]);
      Secured : Conns.Connection_Reference;
      Out_Meta : Tls.Tls_Metadata;
      Status   : Tls.Handshake_Status;
      Ctx      : Conns.Operation_Context;
   begin
      SS.Open (C, SS.Empty_Script);
      Assert (Tls.Security_Mode (Imp) = Net.Implicit_Tls, "implicit-TLS mode");
      TD.Configure (Bk, TD.As_Reference (C'Access), TD.Succeed, Meta);
      Bk.Establish
        (TD.As_Reference (C'Access), Imp, "mail.example.com", Ctx,
         Secured, Out_Meta, Status);
      Assert (Status = Tls.Handshake_Ok, "seam handshake ok");
      Assert (Secured /= null, "seam returned a secured connection");
      Assert
        (Tls.Negotiated_Version (Out_Meta) = Tls.Tls_1_3, "negotiated 1.3");
      Assert
        (Tls.Binding_Kind (Out_Meta) = Tls.Tls_Exporter, "exporter binding");
      Assert (Tls.Binding_Length (Out_Meta) = 8, "8 binding octets");
      Assert
        (Tls.Verification (Out_Meta) = Tls.Verification_Succeeded, "verified");
   end Test_Implicit_Tls_Seam;

   ---------------------------------------------------------------------------
   --  TLS-STARTTLS-002 (TLS-003): a successful STARTTLS discards the pre-TLS
   --  capabilities, bumps the generation, re-EHLOs, and uses the post-TLS caps
   --  (AUTH appears post-TLS; STARTTLS is gone).
   ---------------------------------------------------------------------------

   procedure Test_Starttls_Success (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Bk     : TD.Scripted_Tls_Backend;
      Pre    : constant Caps.Capability_Set := Pre_Tls_Caps;
      Meta   : constant Tls.Tls_Metadata :=
        Tls.Make_Metadata (Tls.Tls_1_2, Cipher => "ECDHE");
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.On_Command (SS.Prefix ("STARTTLS"), SS.Line (220, "Go ahead"))
        & SS.On_Command
            (SS.Prefix ("EHLO"),
             SS.Cont (250, "mail.example.com Hello")
             & SS.Cont (250, "AUTH PLAIN LOGIN")
             & SS.Line (250, "8BITMIME"));
      Ctx    : Conns.Operation_Context;
      Result : ST.Starttls_Result;
   begin
      SS.Open (C, Script);
      TD.Configure (Bk, TD.As_Reference (C'Access), TD.Succeed, Meta);
      ST.Perform
        (Plaintext => TD.As_Reference (C'Access),
         Backend   => Bk,
         Settings  => Settings,
         Policy    => Tls.Required,
         Identity  => Identity,
         Hostname  => "mail.example.com",
         Pre_Tls   => Pre,
         Context   => Ctx,
         Result    => Result);

      Assert (ST.Is_Established (Result), "STARTTLS established");
      Assert (ST.Session_Reusable (Result), "session reusable after success");
      Assert (not ST.Connection_Closed (Result), "connection not closed");
      Assert (TD.Was_Invoked (Bk), "backend was invoked");

      declare
         Post : constant Caps.Capability_Set :=
           ST.Post_Tls_Capabilities (Result);
      begin
         Assert (Caps.Is_Post_Tls (Post), "post-TLS snapshot flagged");
         Assert
           (Caps.Generation (Post) = Caps.Next_Generation (Pre),
            "generation bumped past the pre-TLS snapshot");
         Assert
           (Caps.Supports (Post, Caps.Cap_Auth),
            "post-TLS-only AUTH capability is present");
         Assert
           (not Caps.Supports (Post, Caps.Cap_Starttls),
            "pre-TLS STARTTLS capability is discarded");
      end;
   end Test_Starttls_Success;

   ---------------------------------------------------------------------------
   --  TLS-STARTTLS-003 (TLS-002): a refused 220 closes the connection, marks
   --  the session not reusable, and NO plaintext command follows.
   ---------------------------------------------------------------------------

   procedure Test_Starttls_Refused (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Bk     : TD.Scripted_Tls_Backend;
      Pre    : constant Caps.Capability_Set := Pre_Tls_Caps;
      --  A trailing EHLO step that must NOT be reached: proves no plaintext
      --  fallback command is sent after the refusal.
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.On_Command (SS.Prefix ("STARTTLS"), SS.Line (454, "TLS unavailable"))
        & SS.On_Command (SS.Prefix ("EHLO"), SS.Line (250, "should-not-happen"));
      Ctx    : Conns.Operation_Context;
      Result : ST.Starttls_Result;
   begin
      SS.Open (C, Script);
      TD.Configure (Bk, TD.As_Reference (C'Access), TD.Succeed);
      ST.Perform
        (TD.As_Reference (C'Access), Bk, Settings, Tls.Required, Identity,
         "mail.example.com", Pre, Ctx, Result => Result);

      Assert (not ST.Is_Established (Result), "not established on refusal");
      Assert (ST.Outcome (Result) = ST.Command_Refused, "outcome is refused");
      Assert (not ST.Session_Reusable (Result), "session not reusable");
      Assert (ST.Connection_Closed (Result), "connection closed");
      Assert (SS.Is_Closed (C), "underlying connection closed");
      Assert (not TD.Was_Invoked (Bk), "backend never reached");
      --  The EHLO step was never consumed: no plaintext fallback command.
      Assert (SS.Steps_Remaining (C) = 1, "no command after the refusal");
      Assert (not SS.Saw_Unexpected (C), "no stray command was sent");
   end Test_Starttls_Refused;

   ---------------------------------------------------------------------------
   --  TLS-STARTTLS-004 (TLS-002): a failed handshake closes the connection,
   --  marks the session not reusable, and the connection is never used again.
   ---------------------------------------------------------------------------

   procedure Test_Handshake_Failure (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Bk     : TD.Scripted_Tls_Backend;
      Pre    : constant Caps.Capability_Set := Pre_Tls_Caps;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.On_Command (SS.Prefix ("STARTTLS"), SS.Line (220, "Go ahead"))
        & SS.On_Command (SS.Prefix ("EHLO"), SS.Line (250, "should-not-happen"));
      Ctx    : Conns.Operation_Context;
      Result : ST.Starttls_Result;
   begin
      SS.Open (C, Script);
      TD.Configure (Bk, TD.As_Reference (C'Access), TD.Fail_Generic);
      ST.Perform
        (TD.As_Reference (C'Access), Bk, Settings, Tls.Required, Identity,
         "mail.example.com", Pre, Ctx, Result => Result);

      Assert (not ST.Is_Established (Result), "not established on handshake fail");
      Assert (ST.Outcome (Result) = ST.Handshake_Error, "handshake-error outcome");
      Assert (not ST.Session_Reusable (Result), "session not reusable");
      Assert (ST.Connection_Closed (Result), "connection closed");
      Assert (SS.Is_Closed (C), "underlying connection closed");
      Assert (TD.Was_Invoked (Bk), "backend was invoked");
      --  No post-TLS EHLO: the connection is not used after the failure.
      Assert (SS.Steps_Remaining (C) = 1, "connection not used after failure");
   end Test_Handshake_Failure;

   ---------------------------------------------------------------------------
   --  TLS-VERIFY-003 (TLS-001): a verification failure from the backend yields
   --  a structured TLS Verification_Failed error and closes the connection
   --  without using it.
   ---------------------------------------------------------------------------

   procedure Test_Verification_Failure (T : in out Fixture) is
      pragma Unreferenced (T);
      C      : aliased SS.Scripted_Connection;
      Bk     : TD.Scripted_Tls_Backend;
      Pre    : constant Caps.Capability_Set := Pre_Tls_Caps;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.On_Command (SS.Prefix ("STARTTLS"), SS.Line (220, "Go ahead"))
        & SS.On_Command (SS.Prefix ("EHLO"), SS.Line (250, "should-not-happen"));
      Ctx    : Conns.Operation_Context;
      Result : ST.Starttls_Result;
   begin
      SS.Open (C, Script);
      TD.Configure (Bk, TD.As_Reference (C'Access), TD.Fail_Verification);
      ST.Perform
        (TD.As_Reference (C'Access), Bk, Settings, Tls.Required, Identity,
         "mail.example.com", Pre, Ctx, Result => Result);

      Assert (not ST.Is_Established (Result), "not established on verify fail");
      Assert
        (Errors.Kind (ST.Error (Result)) = Errors.Verification_Failed,
         "error kind is Verification_Failed");
      Assert
        (Errors.Domain (ST.Error (Result)) = Errors.Tls_Domain,
         "error domain is TLS");
      Assert (ST.Connection_Closed (Result), "connection closed");
      Assert (SS.Is_Closed (C), "underlying connection closed");
      Assert (SS.Steps_Remaining (C) = 1, "connection not used after failure");
   end Test_Verification_Failure;

   ---------------------------------------------------------------------------
   --  TLS-STARTTLS-005: Required policy but STARTTLS not advertised fails
   --  closed; Opportunistic with STARTTLS not advertised skips and leaves a
   --  reusable plaintext session.
   ---------------------------------------------------------------------------

   procedure Test_Policy_Not_Advertised (T : in out Fixture) is
      pragma Unreferenced (T);
      No_Tls_Caps : constant Caps.Capability_Set :=
        Caps.Snapshot
          (Caps.Parse
             (Make_Reply ("250-mail.example.com Hello" & CRLF
                          & "250 SIZE 1000000" & CRLF),
              Def, R.Strict, Post_Tls => False, Generation => 1));
      C1, C2  : aliased SS.Scripted_Connection;
      Bk      : TD.Scripted_Tls_Backend;
      Ctx     : Conns.Operation_Context;
      R1, R2  : ST.Starttls_Result;
   begin
      SS.Open (C1, SS.Empty_Script);
      SS.Open (C2, SS.Empty_Script);
      TD.Configure (Bk, TD.As_Reference (C1'Access), TD.Succeed);

      --  Required + not advertised: fail closed.
      ST.Perform
        (TD.As_Reference (C1'Access), Bk, Settings, Tls.Required, Identity,
         "mail.example.com", No_Tls_Caps, Ctx, Result => R1);
      Assert (not ST.Is_Established (R1), "required+absent not established");
      Assert
        (ST.Outcome (R1) = ST.Required_Not_Advertised, "required-not-advertised");
      Assert (not ST.Session_Reusable (R1), "required+absent not reusable");
      Assert (ST.Connection_Closed (R1), "required+absent closes");

      --  Opportunistic + not advertised: skip, stay plaintext, reusable.
      ST.Perform
        (TD.As_Reference (C2'Access), Bk, Settings, Tls.Opportunistic, Identity,
         "mail.example.com", No_Tls_Caps, Ctx, Result => R2);
      Assert (not ST.Is_Established (R2), "opportunistic+absent not established");
      Assert
        (ST.Outcome (R2) = ST.Skipped_Not_Advertised, "skipped-not-advertised");
      Assert (ST.Session_Reusable (R2), "opportunistic skip stays reusable");
      Assert (not ST.Connection_Closed (R2), "opportunistic skip does not close");
      Assert (not SS.Is_Closed (C2), "plaintext session retained");
   end Test_Policy_Not_Advertised;

   ---------------------------------------------------------------------------
   --  TLS-METADATA-001: metadata accessors round-trip their inputs.
   ---------------------------------------------------------------------------

   procedure Test_Metadata_Roundtrip (T : in out Fixture) is
      pragma Unreferenced (T);
      M : constant Tls.Tls_Metadata :=
        Tls.Make_Metadata
          (Negotiated_Version => Tls.Tls_1_3,
           Cipher             => "TLS_CHACHA20_POLY1305_SHA256",
           Subject            => "CN=mx.example.org",
           Issuer             => "CN=Example CA",
           Valid_From         => "2026-01-01",
           Valid_To           => "2027-01-01",
           Fingerprint        => "AA:BB:CC",
           Verification       => Tls.Verification_Succeeded,
           Resumed            => True,
           Binding_Kind       => Tls.Tls_Server_End_Point,
           Binding_Data       => [16#DE#, 16#AD#, 16#BE#, 16#EF#]);
   begin
      Assert (Tls.Cipher (M) = "TLS_CHACHA20_POLY1305_SHA256", "cipher");
      Assert (Tls.Subject (M) = "CN=mx.example.org", "subject");
      Assert (Tls.Issuer (M) = "CN=Example CA", "issuer");
      Assert (Tls.Valid_From (M) = "2026-01-01", "valid from");
      Assert (Tls.Valid_To (M) = "2027-01-01", "valid to");
      Assert (Tls.Fingerprint (M) = "AA:BB:CC", "fingerprint");
      Assert (Tls.Was_Resumed (M), "resumed");
      Assert
        (Tls.Binding_Kind (M) = Tls.Tls_Server_End_Point, "binding kind");
      Assert (Tls.Binding_Length (M) = 4, "binding length");
      Assert
        (Tls.Binding_Data (M) = [16#DE#, 16#AD#, 16#BE#, 16#EF#],
         "binding data round-trips");
   end Test_Metadata_Roundtrip;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("TLS-VERIFY-001: safe defaults verify + min 1.2",
         Test_Default_Settings'Access));
      Suite.Add_Test
        (Caller.Create ("TLS-VERIFY-002: unsafe no-verify records the choice",
         Test_Unsafe_No_Verify'Access));
      Suite.Add_Test
        (Caller.Create ("TLS-STARTTLS-001: implicit-TLS seam + metadata",
         Test_Implicit_Tls_Seam'Access));
      Suite.Add_Test
        (Caller.Create ("TLS-STARTTLS-002: success discards caps + re-EHLO",
         Test_Starttls_Success'Access));
      Suite.Add_Test
        (Caller.Create ("TLS-STARTTLS-003: 220 refused closes, no fallback",
         Test_Starttls_Refused'Access));
      Suite.Add_Test
        (Caller.Create ("TLS-STARTTLS-004: handshake failure closes",
         Test_Handshake_Failure'Access));
      Suite.Add_Test
        (Caller.Create ("TLS-VERIFY-003: verification failure is structured",
         Test_Verification_Failure'Access));
      Suite.Add_Test
        (Caller.Create ("TLS-STARTTLS-005: policy re-evaluation not advertised",
         Test_Policy_Not_Advertised'Access));
      Suite.Add_Test
        (Caller.Create ("TLS-METADATA-001: metadata round-trip",
         Test_Metadata_Roundtrip'Access));
   end Add_Tests;

end Tls_Tests;
