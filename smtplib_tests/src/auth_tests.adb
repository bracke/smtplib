with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Authentication;
with Smtplib.Authentication.Mechanisms;
with Smtplib.Capabilities;
with Smtplib.Errors;
with Smtplib.Extensions;
with Smtplib.Internal.Secrets;
with Smtplib.Limits;
with Smtplib.Network.Connections;
with Smtplib.Protocol_Replies;

with Scripted_Servers;

package body Auth_Tests is

   use Smtplib;
   package Auth renames Smtplib.Authentication;
   package Mech renames Smtplib.Authentication.Mechanisms;
   package Caps renames Smtplib.Capabilities;
   package Errors renames Smtplib.Errors;
   package R renames Smtplib.Protocol_Replies;
   package Conns renames Smtplib.Network.Connections;
   package Sec renames Smtplib.Internal.Secrets;
   package SS renames Scripted_Servers;

   use type Auth.Auth_Outcome;
   use type Auth.Mechanism_Name;
   use type Auth.Step_Action;
   use type Errors.Error_Domain;
   use type SS.Script;

   CRLF : constant String := ASCII.CR & ASCII.LF;
   SOH  : constant Character := Character'Val (1);
   NUL  : constant Character := Character'Val (0);

   Def : constant Smtplib.Limits.Resource_Limits :=
     Smtplib.Limits.Conservative_Defaults;

   --  RFC 7677 SCRAM-SHA-256 test vector (user "user", password "pencil").
   Client_Nonce : constant String := "rOprNGfwEbeRWgbNEkqO";
   Server_First : constant String :=
     "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
     & "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
   Expect_Cf    : constant String := "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
   Expect_Final : constant String :=
     "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
     & "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
   Server_Final : constant String :=
     "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

   ---------------------------------------------------------------------------
   --  Helpers
   ---------------------------------------------------------------------------

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   function Make_Reply (Text : String) return R.Reply is
      P        : R.Reply_Parser := R.New_Parser (Def);
      Consumed : Natural;
   begin
      R.Feed (P, Bytes (Text), Consumed);
      return R.Current_Reply (P);
   end Make_Reply;

   --  A post-TLS capability snapshot advertising the given AUTH mechanisms.
   function Make_Caps (Mechs : String) return Caps.Capability_Set is
      Reply : constant R.Reply :=
        Make_Reply
          ("250-mail.example.com Hello" & CRLF
           & "250 AUTH " & Mechs & CRLF);
      PO : constant Caps.Parse_Outcome :=
        Caps.Parse (Reply, Def, R.Strict, Post_Tls => True, Generation => 2);
   begin
      return Caps.Snapshot (PO);
   end Make_Caps;

   --  Whether an error carries the substring anywhere in its rendered text
   --  fields (message key, context, argument names/values).
   function Mentions (E : Errors.Error; Needle : String) return Boolean is
      function Has (Hay : String) return Boolean is
      begin
         if Needle'Length = 0 or else Hay'Length < Needle'Length then
            return False;
         end if;
         for I in Hay'First .. Hay'Last - Needle'Length + 1 loop
            if Hay (I .. I + Needle'Length - 1) = Needle then
               return True;
            end if;
         end loop;
         return False;
      end Has;
   begin
      if Has (Errors.Message_Key (E)) then
         return True;
      end if;
      if Errors.Has_Context (E) and then Has (Errors.Context (E)) then
         return True;
      end if;
      for I in 1 .. Errors.Argument_Count (E) loop
         if Has (Errors.Argument_Name (E, I))
           or else Has (Errors.Argument_Value (E, I))
         then
            return True;
         end if;
      end loop;
      return False;
   end Mentions;

   ---------------------------------------------------------------------------
   --  Doubles
   ---------------------------------------------------------------------------

   --  A provider that supplies a fixed username/password.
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

   --  A provider that has no credentials to offer.
   type Missing_Provider is limited new Auth.Credential_Provider with
     null record;

   overriding procedure Provide
     (Provider : in out Missing_Provider;
      Request  : Auth.Credential_Request;
      Cred     : in out Auth.Credentials;
      Status   : out Auth.Provision_Status)
   is
      pragma Unreferenced (Provider, Request, Cred);
   begin
      Status := Auth.Credentials_Unavailable;
   end Provide;

   --  A deterministic random source (unused by the PLAIN/LOGIN engine paths).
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
   --  Mechanism vector tests
   ---------------------------------------------------------------------------

   procedure Test_Plain_Vector (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : Auth.Credentials;
      M   : Mech.Plain_Mechanism;
      Out_Msg : Auth.Sasl_Message;
      Has : Boolean;
   begin
      Auth.Set_Username (C, "test");
      Auth.Set_Password (C, "secret");
      Mech.Init (M);
      M.Begin_Auth (C, Out_Msg, Has);
      Assert (Has, "PLAIN has an initial response");
      Assert
        (Auth.To_String (Out_Msg) = NUL & "test" & NUL & "secret",
         "PLAIN payload is authzid<0>authcid<0>password");
   end Test_Plain_Vector;

   procedure Test_Login_Vector (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : Auth.Credentials;
      M   : Mech.Login_Mechanism;
      Out_Msg : Auth.Sasl_Message;
      Has : Boolean;
      Act : Auth.Step_Action;
   begin
      Auth.Set_Username (C, "test");
      Auth.Set_Password (C, "secret");
      Mech.Init (M);
      M.Begin_Auth (C, Out_Msg, Has);
      Assert (not Has, "LOGIN has no initial response");
      M.Step (C, Bytes ("Username:"), Out_Msg, Act);
      Assert (Auth.To_String (Out_Msg) = "test", "LOGIN round 1 = username");
      Assert (Act = Auth.Send_Response, "LOGIN round 1 sends a response");
      M.Step (C, Bytes ("Password:"), Out_Msg, Act);
      Assert (Auth.To_String (Out_Msg) = "secret", "LOGIN round 2 = password");
      Assert (Act = Auth.Send_Response, "LOGIN round 2 sends a response");
   end Test_Login_Vector;

   procedure Test_Scram_Vector (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : Auth.Credentials;
      M   : Mech.Scram_Mechanism;
      Out_Msg : Auth.Sasl_Message;
      Has : Boolean;
      Act : Auth.Step_Action;
   begin
      Auth.Set_Username (C, "user");
      Auth.Set_Password (C, "pencil");
      Mech.Init_Scram (M, Client_Nonce);

      M.Begin_Auth (C, Out_Msg, Has);
      Assert (Has, "SCRAM has an initial response");
      Assert
        (Auth.To_String (Out_Msg) = Expect_Cf, "SCRAM client-first is exact");

      M.Step (C, Bytes (Server_First), Out_Msg, Act);
      Assert
        (Auth.To_String (Out_Msg) = Expect_Final,
         "SCRAM client-final proof matches RFC 7677");
      Assert (Act = Auth.Send_Response, "client-final is sent");

      M.Step (C, Bytes (Server_Final), Out_Msg, Act);
      Assert (Act = Auth.Send_Empty_Response, "server-final verified, empty ack");
      Assert (M.Mutual_Auth_Verified, "SCRAM server signature verified");
   end Test_Scram_Vector;

   procedure Test_Scram_Tampered (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : Auth.Credentials;
      M   : Mech.Scram_Mechanism;
      Out_Msg : Auth.Sasl_Message;
      Has : Boolean;
      Act : Auth.Step_Action;
   begin
      Auth.Set_Username (C, "user");
      Auth.Set_Password (C, "pencil");
      Mech.Init_Scram (M, Client_Nonce);
      M.Begin_Auth (C, Out_Msg, Has);
      M.Step (C, Bytes (Server_First), Out_Msg, Act);
      --  A tampered server signature (first proof char flipped) is rejected.
      M.Step (C, Bytes ("v=7rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="),
              Out_Msg, Act);
      Assert (Act = Auth.Cancel_Auth, "tampered server signature is cancelled");
      Assert
        (not M.Mutual_Auth_Verified, "tampered server signature not verified");
   end Test_Scram_Tampered;

   procedure Test_Scram_Plus_Vector (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : Auth.Credentials;
      M   : Mech.Scram_Mechanism;
      Out_Msg : Auth.Sasl_Message;
      Has : Boolean;
      Act : Auth.Step_Action;
      Cb  : constant Octet_Array := Bytes ("cbdata-0123456789");
      Expect_Plus_Final : constant String :=
        "c=cD10bHMtc2VydmVyLWVuZC1wb2ludCwsY2JkYXRhLTAxMjM0NTY3ODk=,"
        & "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
        & "p=A1h+VtMzvBRaHOG4VNqeoYXkknBaTpXqkP59XnDuq4Y=";
   begin
      Auth.Set_Username (C, "user");
      Auth.Set_Password (C, "pencil");
      Mech.Init_Scram_Plus (M, Client_Nonce, "tls-server-end-point", Cb);
      M.Begin_Auth (C, Out_Msg, Has);
      Assert
        (Auth.To_String (Out_Msg)
           = "p=tls-server-end-point,,n=user,r=" & Client_Nonce,
         "SCRAM-PLUS client-first carries the p= channel-binding header");
      M.Step (C, Bytes (Server_First), Out_Msg, Act);
      Assert
        (Auth.To_String (Out_Msg) = Expect_Plus_Final,
         "SCRAM-PLUS folds the channel binding into c= and the proof");
      M.Step (C, Bytes ("v=jFFcX5CLvhZxBV8hbogDaOx0A6lGqtJQIbMmkkMfpXk="),
              Out_Msg, Act);
      Assert (Act = Auth.Send_Empty_Response, "SCRAM-PLUS server verified");
      Assert (M.Mutual_Auth_Verified, "SCRAM-PLUS mutual auth verified");
   end Test_Scram_Plus_Vector;

   procedure Test_Xoauth2_Vector (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : Auth.Credentials;
      M   : Mech.Xoauth2_Mechanism;
      Out_Msg : Auth.Sasl_Message;
      Has : Boolean;
   begin
      Auth.Set_Username (C, "user@example.com");
      Auth.Set_Token (C, "tok123");
      Mech.Init (M);
      M.Begin_Auth (C, Out_Msg, Has);
      Assert (Has, "XOAUTH2 has an initial response");
      Assert
        (Auth.To_String (Out_Msg)
           = "user=user@example.com" & SOH & "auth=Bearer tok123" & SOH & SOH,
         "XOAUTH2 exact bytes");
   end Test_Xoauth2_Vector;

   procedure Test_Oauthbearer_Vector (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : Auth.Credentials;
      M   : Mech.Oauthbearer_Mechanism;
      Out_Msg : Auth.Sasl_Message;
      Has : Boolean;
   begin
      Auth.Set_Username (C, "user@example.com");
      Auth.Set_Token (C, "tok123");
      Mech.Init_Oauthbearer (M, "server.example.com", 587);
      M.Begin_Auth (C, Out_Msg, Has);
      Assert (Has, "OAUTHBEARER has an initial response");
      Assert
        (Auth.To_String (Out_Msg)
           = "n,a=user@example.com," & SOH & "host=server.example.com" & SOH
             & "port=587" & SOH & "auth=Bearer tok123" & SOH & SOH,
         "OAUTHBEARER exact bytes (RFC 7628)");
   end Test_Oauthbearer_Vector;

   procedure Test_Cram_Md5_Vector (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : Auth.Credentials;
      M   : Mech.Cram_Md5_Mechanism;
      Out_Msg : Auth.Sasl_Message;
      Has : Boolean;
      Act : Auth.Step_Action;
   begin
      Auth.Set_Username (C, "tim");
      Auth.Set_Password (C, "tanstaaftanstaaf");
      Mech.Init (M);
      M.Begin_Auth (C, Out_Msg, Has);
      Assert (not Has, "CRAM-MD5 has no initial response");
      M.Step (C, Bytes ("<1896.697170952@postoffice.reston.mci.net>"),
              Out_Msg, Act);
      Assert
        (Auth.To_String (Out_Msg)
           = "tim b913a602c7eda7a495b4e6e7334d3890",
         "CRAM-MD5 HMAC-MD5 digest matches RFC 2195");
   end Test_Cram_Md5_Vector;

   ---------------------------------------------------------------------------
   --  Engine tests
   ---------------------------------------------------------------------------

   procedure Test_Engine_Plain (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : SS.Scripted_Connection;
      P   : Pw_Provider;
      Rnd : Zero_Random;
      Ctx : Conns.Operation_Context;
      Res : Auth.Auth_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.On_Command
            (SS.Prefix ("AUTH PLAIN"),
             SS.Line (235, "2.7.0 Authentication successful"));
   begin
      SS.Open (C, Script);
      Auth.Authenticate
        (Conn        => C,
         Provider    => P,
         Server      => Make_Caps ("PLAIN"),
         Policy      => Auth.Default_Policy,
         Server_Host => "mail.example.com",
         Tls_Active  => True,
         Random      => Rnd,
         Context     => Ctx,
         Result      => Res);
      Assert (Auth.Is_Authenticated (Res), "AUTH PLAIN succeeds on 235");
      Assert
        (Auth.Mechanism_Used (Res) = Auth.Mech_Plain, "PLAIN was used");
   end Test_Engine_Plain;

   procedure Test_Engine_Login (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : SS.Scripted_Connection;
      P   : Pw_Provider;
      Rnd : Zero_Random;
      Ctx : Conns.Operation_Context;
      Res : Auth.Auth_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.On_Command (SS.Prefix ("AUTH LOGIN"), SS.Line (334, "VXNlcm5hbWU6"))
        & SS.Expect_Response (SS.Line (334, "UGFzc3dvcmQ6"))
        & SS.Expect_Response (SS.Line (235, "2.7.0 OK"));
   begin
      SS.Open (C, Script);
      Auth.Authenticate
        (Conn        => C,
         Provider    => P,
         Server      => Make_Caps ("LOGIN"),
         Policy      => Auth.Default_Policy,
         Server_Host => "mail.example.com",
         Tls_Active  => True,
         Random      => Rnd,
         Context     => Ctx,
         Result      => Res);
      Assert (Auth.Is_Authenticated (Res), "AUTH LOGIN two-round succeeds");
      Assert (Auth.Mechanism_Used (Res) = Auth.Mech_Login, "LOGIN was used");
      Assert (SS.Auth_Response_Count (C) = 2, "two captured responses");
      Assert
        (SS.Auth_Response (C, 1) = "dGVzdA==", "round 1 is base64(username)");
      Assert
        (SS.Auth_Response (C, 2) = "c2VjcmV0", "round 2 is base64(password)");
   end Test_Engine_Login;

   procedure Test_Engine_Rejected (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : SS.Scripted_Connection;
      P   : Pw_Provider;
      Rnd : Zero_Random;
      Ctx : Conns.Operation_Context;
      Res : Auth.Auth_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.On_Command
            (SS.Prefix ("AUTH PLAIN"),
             SS.Line (535, "5.7.8 Authentication credentials invalid"));
   begin
      SS.Open (C, Script);
      Auth.Authenticate
        (Conn        => C,
         Provider    => P,
         Server      => Make_Caps ("PLAIN"),
         Policy      => Auth.Default_Policy,
         Server_Host => "mail.example.com",
         Tls_Active  => True,
         Random      => Rnd,
         Context     => Ctx,
         Result      => Res);
      Assert (not Auth.Is_Authenticated (Res), "535 is not success");
      Assert (Auth.Outcome (Res) = Auth.Rejected, "outcome is Rejected");
      Assert
        (Errors.Domain (Auth.Error (Res)) = Errors.Authentication_Domain,
         "error is authentication-domain");
      --  AUTH-002: the failed-auth error carries no password bytes.
      Assert
        (not Mentions (Auth.Error (Res), "secret"),
         "AUTH-002: no password in the failure error");
   end Test_Engine_Rejected;

   procedure Test_Refuse_Without_Tls (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : SS.Scripted_Connection;
      P   : Pw_Provider;
      Rnd : Zero_Random;
      Ctx : Conns.Operation_Context;
      Res : Auth.Auth_Result;
   begin
      --  Empty script: any command the client writes trips Saw_Unexpected.
      SS.Open (C, SS.Empty_Script);
      Auth.Authenticate
        (Conn        => C,
         Provider    => P,
         Server      => Make_Caps ("PLAIN"),
         Policy      => Auth.Default_Policy,
         Server_Host => "mail.example.com",
         Tls_Active  => False,
         Random      => Rnd,
         Context     => Ctx,
         Result      => Res);
      Assert
        (Auth.Outcome (Res) = Auth.Tls_Required,
         "AUTH-001: password mechanism refused without TLS");
      Assert
        (not SS.Saw_Unexpected (C),
         "AUTH-001: nothing was written to the wire before the refusal");
   end Test_Refuse_Without_Tls;

   procedure Test_Credentials_Missing (T : in out Fixture) is
      pragma Unreferenced (T);
      C   : SS.Scripted_Connection;
      P   : Missing_Provider;
      Rnd : Zero_Random;
      Ctx : Conns.Operation_Context;
      Res : Auth.Auth_Result;
   begin
      SS.Open (C, SS.Empty_Script);
      Auth.Authenticate
        (Conn        => C,
         Provider    => P,
         Server      => Make_Caps ("PLAIN"),
         Policy      => Auth.Default_Policy,
         Server_Host => "mail.example.com",
         Tls_Active  => True,
         Random      => Rnd,
         Context     => Ctx,
         Result      => Res);
      Assert
        (Auth.Outcome (Res) = Auth.Credentials_Unavailable,
         "missing credentials surface as Credentials_Unavailable");
      Assert
        (not SS.Saw_Unexpected (C), "no wire write when credentials are absent");
   end Test_Credentials_Missing;

   ---------------------------------------------------------------------------
   --  Selection tests
   ---------------------------------------------------------------------------

   procedure Test_Select_Strongest (T : in out Fixture) is
      pragma Unreferenced (T);
      Srv : constant Caps.Capability_Set :=
        Make_Caps ("PLAIN LOGIN SCRAM-SHA-256");
      Sel : constant Auth.Selection_Result :=
        Auth.Select_Mechanism (Auth.Default_Policy, Srv, Tls_Active => True);
   begin
      Assert (Sel.Selected, "a mechanism is selected");
      Assert
        (Sel.Mechanism = Auth.Mech_Scram_Sha_256,
         "strongest-available picks SCRAM-SHA-256 over PLAIN/LOGIN");
   end Test_Select_Strongest;

   procedure Test_No_Downgrade (T : in out Fixture) is
      pragma Unreferenced (T);
      Srv  : constant Caps.Capability_Set := Make_Caps ("SCRAM-SHA-256 PLAIN");
      Excl : constant Auth.Mechanism_Set :=
        [Auth.Mech_Scram_Sha_256 => True, others => False];
      Down : Auth.Selection_Policy := Auth.Default_Policy;
      Sel_No   : constant Auth.Selection_Result :=
        Auth.Select_Mechanism
          (Auth.Default_Policy, Srv, Tls_Active => True, Excluded => Excl);
   begin
      Assert
        (not Sel_No.Selected,
         "after SCRAM is rejected, no auto-downgrade to PLAIN");
      Down.Allow_Downgrade_After_Reject := True;
      declare
         Sel_Yes : constant Auth.Selection_Result :=
           Auth.Select_Mechanism
             (Down, Srv, Tls_Active => True, Excluded => Excl);
      begin
         Assert (Sel_Yes.Selected, "explicit downgrade permission selects one");
         Assert
           (Sel_Yes.Mechanism = Auth.Mech_Plain,
            "with permission, PLAIN is chosen after SCRAM rejection");
      end;
   end Test_No_Downgrade;

   ---------------------------------------------------------------------------
   --  Secret handling
   ---------------------------------------------------------------------------

   procedure Test_Secret_Lifecycle (T : in out Fixture) is
      pragma Unreferenced (T);
      S    : Sec.Secret;
      Buf  : Octet_Array (1 .. 7);
      Last : Natural;
      Text : String (1 .. 7);
   begin
      Sec.Set (S, "hunter2");
      Assert (Sec.Length (S) = 7, "secret length is 7");
      Assert (not Sec.Is_Empty (S), "secret is not empty");

      Sec.Read (S, Buf, Last);
      Assert (Last = Buf'Last, "read fills the whole buffer");
      for I in Buf'Range loop
         Text (I) := Character'Val (Natural (Buf (I)));
      end loop;
      Assert (Text = "hunter2", "read yields the stored octets");

      Sec.Wipe (Buf);
      Assert ((for all B of Buf => B = 0), "wipe zeroes the working buffer");

      Sec.Clear (S);
      Assert (Sec.Is_Empty (S), "clear empties the secret");
      Assert (Sec.Length (S) = 0, "cleared secret has length 0");
   end Test_Secret_Lifecycle;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("AUTH-PLAIN-001: PLAIN payload exact bytes",
         Test_Plain_Vector'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-LOGIN-001: LOGIN two-round exact bytes",
         Test_Login_Vector'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-SCRAM-001: SCRAM-SHA-256 RFC 7677 proof + verify",
         Test_Scram_Vector'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-SCRAM-002: tampered server signature rejected",
         Test_Scram_Tampered'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-SCRAM-PLUS-001: channel-binding vector",
         Test_Scram_Plus_Vector'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-XOAUTH2-001: XOAUTH2 exact bytes",
         Test_Xoauth2_Vector'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-OAUTHBEARER-001: OAUTHBEARER exact bytes",
         Test_Oauthbearer_Vector'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-CRAM-001: CRAM-MD5 RFC 2195 vector",
         Test_Cram_Md5_Vector'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-ENGINE-001: AUTH PLAIN engine success",
         Test_Engine_Plain'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-ENGINE-002: AUTH LOGIN engine two-round",
         Test_Engine_Login'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-002: rejected auth surfaces structured, no secret",
         Test_Engine_Rejected'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-001: password mechanism refused without TLS",
         Test_Refuse_Without_Tls'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-ENGINE-003: missing credentials surfaced",
         Test_Credentials_Missing'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-SELECT-001: strongest-available selection",
         Test_Select_Strongest'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-SELECT-002: no auto-downgrade after rejection",
         Test_No_Downgrade'Access));
      Suite.Add_Test
        (Caller.Create ("AUTH-SECRET-001: secret set/read/wipe/clear lifecycle",
         Test_Secret_Lifecycle'Access));
   end Add_Tests;

end Auth_Tests;
