with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Errors;
with Smtplib.Network;
with Smtplib.Network.Connections;
with Smtplib.Proxies;

with Scripted_Servers;

package body Proxy_Tests is

   use Smtplib;
   package Px renames Smtplib.Proxies;
   package SS renames Scripted_Servers;

   use type Px.Tunnel_Outcome;
   use type Errors.Error_Kind;
   use type SS.Script;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   --  One octet as a one-character String, for building binary replies.
   function Ch (V : Natural) return String is (String'(1 => Character'Val (V)));

   ---------------------------------------------------------------------------
   --  Credential-redaction helper
   ---------------------------------------------------------------------------

   function Contains (Haystack, Needle : String) return Boolean is
   begin
      if Needle'Length = 0 or else Needle'Length > Haystack'Length then
         return False;
      end if;
      for I in Haystack'First .. Haystack'Last - Needle'Length + 1 loop
         if Haystack (I .. I + Needle'Length - 1) = Needle then
            return True;
         end if;
      end loop;
      return False;
   end Contains;

   --  Whether a structured error mentions Secret anywhere a caller could read
   --  it: the message key, the context, and every argument name and value.
   function Mentions (E : Errors.Error; Secret : String) return Boolean is
   begin
      if Contains (Errors.Message_Key (E), Secret) then
         return True;
      end if;
      if Errors.Has_Context (E) and then Contains (Errors.Context (E), Secret)
      then
         return True;
      end if;
      for I in 1 .. Errors.Argument_Count (E) loop
         if Contains (Errors.Argument_Name (E, I), Secret)
           or else Contains (Errors.Argument_Value (E, I), Secret)
         then
            return True;
         end if;
      end loop;
      return False;
   end Mentions;

   User   : constant String := "alice";
   Secret : constant String := "s3cr3t-pw";

   Ctx    : Smtplib.Network.Connections.Operation_Context;

   ---------------------------------------------------------------------------
   --  HTTP CONNECT
   ---------------------------------------------------------------------------

   procedure Test_Connect_Success (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings (Px.Http_Connect, "proxy.example", 8_080);
      Target : constant Px.Proxy_Target :=
        Px.Domain_Destination ("mail.example.com", 587);
      Result : Px.Tunnel_Result;
   begin
      SS.Open (C,
        SS.Empty_Script
        & SS.Speak ("HTTP/1.1 200 Connection established" & CRLF & CRLF));
      Px.Http_Connect_Tunnel (C, S, Target, Ctx, Result);
      Assert (Px.Is_Established (Result), "2xx establishes the tunnel");
   end Test_Connect_Success;

   procedure Test_Connect_Rejected (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings (Px.Http_Connect, "proxy.example", 8_080);
      Target : constant Px.Proxy_Target :=
        Px.Domain_Destination ("mail.example.com", 587);
      Result : Px.Tunnel_Result;
   begin
      SS.Open (C,
        SS.Empty_Script & SS.Speak ("HTTP/1.1 403 Forbidden" & CRLF & CRLF));
      Px.Http_Connect_Tunnel (C, S, Target, Ctx, Result);
      Assert (not Px.Is_Established (Result), "non-2xx is rejected");
      Assert (Px.Outcome (Result) = Px.Tunnel_Rejected, "rejected outcome");
   end Test_Connect_Rejected;

   procedure Test_Connect_Malformed (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings (Px.Http_Connect, "proxy.example", 8_080);
      Target : constant Px.Proxy_Target :=
        Px.Domain_Destination ("mail.example.com", 587);
      Result : Px.Tunnel_Result;
   begin
      SS.Open (C,
        SS.Empty_Script & SS.Speak ("NOT-HTTP garbage line" & CRLF & CRLF));
      Px.Http_Connect_Tunnel (C, S, Target, Ctx, Result);
      Assert (not Px.Is_Established (Result), "malformed status refused");
      Assert (Px.Outcome (Result) = Px.Tunnel_Malformed, "malformed outcome");
   end Test_Connect_Malformed;

   procedure Test_Connect_Oversize (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings (Px.Http_Connect, "proxy.example", 8_080);
      Target : constant Px.Proxy_Target :=
        Px.Domain_Destination ("mail.example.com", 587);
      Result : Px.Tunnel_Result;
      Filler : constant String := [1 .. 1_000 => 'A'];
      Script : SS.Script := SS.Empty_Script;
   begin
      --  Five 1000-octet chunks with no terminator exceed Max_Http_Response.
      for I in 1 .. 5 loop
         Script := Script & SS.Speak (Filler);
      end loop;
      SS.Open (C, Script);
      Px.Http_Connect_Tunnel (C, S, Target, Ctx, Result);
      Assert (not Px.Is_Established (Result), "oversize response refused");
      Assert (Px.Outcome (Result) = Px.Tunnel_Malformed, "oversize is malformed");
   end Test_Connect_Oversize;

   procedure Test_Connect_Basic_Cleartext_Refused (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings
          (Px.Http_Connect, "proxy.example", 8_080,
           Auth => Px.Username_Password, Username => User, Password => Secret,
           Transport_Security => Smtplib.Network.Plaintext);
      Target : constant Px.Proxy_Target :=
        Px.Domain_Destination ("mail.example.com", 587);
      Result : Px.Tunnel_Result;
   begin
      --  No opt-in: the negotiator must refuse before sending anything.
      SS.Open (C, SS.Empty_Script & SS.Speak ("HTTP/1.1 200 OK" & CRLF & CRLF));
      Px.Http_Connect_Tunnel (C, S, Target, Ctx, Result);
      Assert (not Px.Is_Established (Result), "cleartext Basic refused");
      Assert
        (Px.Outcome (Result) = Px.Tunnel_Policy_Refused, "policy-refused outcome");
      Assert
        (Errors.Kind (Px.Error (Result)) = Errors.Permission_Denied,
         "permission-denied error");
      Assert
        (not Mentions (Px.Error (Result), Secret), "password not in the error");
   end Test_Connect_Basic_Cleartext_Refused;

   procedure Test_Connect_Redaction (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      --  Opt-in allows sending Basic over cleartext; the proxy still rejects.
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings
          (Px.Http_Connect, "proxy.example", 8_080,
           Auth => Px.Username_Password, Username => User, Password => Secret,
           Transport_Security => Smtplib.Network.Plaintext,
           Allow_Basic_Over_Cleartext => True);
      Target : constant Px.Proxy_Target :=
        Px.Domain_Destination ("mail.example.com", 587);
      Result : Px.Tunnel_Result;
   begin
      SS.Open (C,
        SS.Empty_Script
        & SS.Speak ("HTTP/1.1 407 Proxy Authentication Required" & CRLF & CRLF));
      Px.Http_Connect_Tunnel (C, S, Target, Ctx, Result);
      Assert (not Px.Is_Established (Result), "proxy rejected the auth");
      Assert
        (not Mentions (Px.Error (Result), Secret),
         "password never appears in the error");
      Assert
        (not Mentions (Px.Error (Result), User),
         "username never appears in the error");
   end Test_Connect_Redaction;

   ---------------------------------------------------------------------------
   --  SOCKS5
   ---------------------------------------------------------------------------

   --  A no-auth method selection followed by a successful IPv4-bound reply.
   function Socks5_Ok_Reply return String is
     (Ch (5) & Ch (0)                                   --  method: no-auth
      & Ch (5) & Ch (0) & Ch (0) & Ch (1)               --  ver, rep=0, rsv, atyp
      & Ch (127) & Ch (0) & Ch (0) & Ch (1)             --  bnd.addr
      & Ch (0) & Ch (25));                              --  bnd.port

   procedure Test_Socks5_No_Auth (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings (Px.Socks5, "proxy.example", 1_080,
                                Dns => Px.Proxy_Dns);
      Target : constant Px.Proxy_Target :=
        Px.Domain_Destination ("mail.example.com", 25);
      Result : Px.Tunnel_Result;
   begin
      SS.Open (C, SS.Empty_Script & SS.Speak (Socks5_Ok_Reply));
      Px.Socks5_Tunnel (C, S, Target, Ctx, Result);
      Assert (Px.Is_Established (Result),
              "no-auth domain CONNECT (proxy DNS) established");
   end Test_Socks5_No_Auth;

   procedure Test_Socks5_Userpass_Success (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings
          (Px.Socks5, "proxy.example", 1_080, Dns => Px.Local_Dns,
           Auth => Px.Username_Password, Username => User, Password => Secret);
      Target : constant Px.Proxy_Target :=
        Px.IPv4_Destination (203, 0, 113, 5, 25);
      Result : Px.Tunnel_Result;
   begin
      SS.Open (C,
        SS.Empty_Script
        & SS.Speak
            (Ch (5) & Ch (2)                            --  method: user/pass
             & Ch (1) & Ch (0)                          --  auth status ok
             & Ch (5) & Ch (0) & Ch (0) & Ch (1)
             & Ch (203) & Ch (0) & Ch (113) & Ch (5)
             & Ch (0) & Ch (25)));
      Px.Socks5_Tunnel (C, S, Target, Ctx, Result);
      Assert (Px.Is_Established (Result),
              "user/pass IPv4 CONNECT (local DNS) established");
   end Test_Socks5_Userpass_Success;

   procedure Test_Socks5_Userpass_Failure (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings
          (Px.Socks5, "proxy.example", 1_080,
           Auth => Px.Username_Password, Username => User, Password => Secret);
      Target : constant Px.Proxy_Target :=
        Px.IPv4_Destination (203, 0, 113, 5, 25);
      Result : Px.Tunnel_Result;
   begin
      SS.Open (C,
        SS.Empty_Script
        & SS.Speak (Ch (5) & Ch (2) & Ch (1) & Ch (1)));  --  auth status != 0
      Px.Socks5_Tunnel (C, S, Target, Ctx, Result);
      Assert (not Px.Is_Established (Result), "bad credentials rejected");
      Assert (Px.Outcome (Result) = Px.Tunnel_Auth_Refused, "auth refused");
      Assert
        (not Mentions (Px.Error (Result), Secret), "password not in the error");
      Assert
        (not Mentions (Px.Error (Result), User), "username not in the error");
   end Test_Socks5_Userpass_Failure;

   procedure Test_Socks5_IPv6 (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings (Px.Socks5, "proxy.example", 1_080);
      Target : constant Px.Proxy_Target :=
        Px.IPv6_Destination
          ([1 => 16#20#, 2 => 16#01#, 3 => 16#0d#, 4 => 16#b8#, 5 .. 16 => 0],
           25);
      Result  : Px.Tunnel_Result;
      Zeros16 : constant String := [1 .. 16 => Character'Val (0)];
      Reply   : constant String :=
        Ch (5) & Ch (0) & Ch (0) & Ch (4)          --  ver, rep=0, rsv, atyp=IPv6
        & Zeros16                                  --  bnd.addr (16 octets)
        & Ch (0) & Ch (25);                        --  bnd.port
   begin
      SS.Open (C, SS.Empty_Script & SS.Speak (Ch (5) & Ch (0)) & SS.Speak (Reply));
      Px.Socks5_Tunnel (C, S, Target, Ctx, Result);
      Assert (Px.Is_Established (Result), "IPv6 CONNECT established");
   end Test_Socks5_IPv6;

   procedure Test_Socks5_Local_Dns_Domain (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings (Px.Socks5, "proxy.example", 1_080,
                                Dns => Px.Local_Dns);
      Target : constant Px.Proxy_Target :=
        Px.Domain_Destination ("mail.example.com", 25);
      Result : Px.Tunnel_Result;
   begin
      SS.Open (C, SS.Empty_Script);
      Px.Socks5_Tunnel (C, S, Target, Ctx, Result);
      Assert (not Px.Is_Established (Result),
              "domain target under Local_Dns is a config error");
      Assert (Px.Outcome (Result) = Px.Tunnel_Config_Error, "config-error outcome");
   end Test_Socks5_Local_Dns_Domain;

   procedure Test_Socks5_Rejected (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings (Px.Socks5, "proxy.example", 1_080);
      Target : constant Px.Proxy_Target :=
        Px.IPv4_Destination (203, 0, 113, 5, 25);
      Result : Px.Tunnel_Result;
   begin
      SS.Open (C,
        SS.Empty_Script
        & SS.Speak
            (Ch (5) & Ch (0)
             & Ch (5) & Ch (2) & Ch (0) & Ch (1)          --  rep = 2 (denied)
             & Ch (0) & Ch (0) & Ch (0) & Ch (0)
             & Ch (0) & Ch (0)));
      Px.Socks5_Tunnel (C, S, Target, Ctx, Result);
      Assert (not Px.Is_Established (Result), "non-zero rep is rejected");
      Assert (Px.Outcome (Result) = Px.Tunnel_Rejected, "rejected outcome");
   end Test_Socks5_Rejected;

   procedure Test_Socks5_Malformed (T : in out Fixture) is
      pragma Unreferenced (T);
      C : aliased SS.Scripted_Connection;
      S : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings (Px.Socks5, "proxy.example", 1_080);
      Target : constant Px.Proxy_Target :=
        Px.IPv4_Destination (203, 0, 113, 5, 25);
      Result : Px.Tunnel_Result;
   begin
      --  Method-selection version is not 5: malformed.
      SS.Open (C, SS.Empty_Script & SS.Speak (Ch (0) & Ch (0)));
      Px.Socks5_Tunnel (C, S, Target, Ctx, Result);
      Assert (not Px.Is_Established (Result), "bad greeting version refused");
      Assert (Px.Outcome (Result) = Px.Tunnel_Malformed, "malformed outcome");
   end Test_Socks5_Malformed;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("PROXY-CONNECT-001: HTTP CONNECT 2xx success",
         Test_Connect_Success'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-CONNECT-002: HTTP CONNECT non-2xx rejected",
         Test_Connect_Rejected'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-CONNECT-003: HTTP CONNECT malformed status",
         Test_Connect_Malformed'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-CONNECT-004: HTTP CONNECT oversize response",
         Test_Connect_Oversize'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-CONNECT-005: Basic over cleartext refused",
         Test_Connect_Basic_Cleartext_Refused'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-CONNECT-006: credentials redacted on failure",
         Test_Connect_Redaction'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-SOCKS5-001: no-auth domain (proxy DNS) success",
         Test_Socks5_No_Auth'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-SOCKS5-002: user/pass IPv4 (local DNS) success",
         Test_Socks5_Userpass_Success'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-SOCKS5-003: user/pass failure (redacted)",
         Test_Socks5_Userpass_Failure'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-SOCKS5-004: IPv6 target success",
         Test_Socks5_IPv6'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-SOCKS5-005: domain under local DNS is config error",
         Test_Socks5_Local_Dns_Domain'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-SOCKS5-006: non-zero reply code rejected",
         Test_Socks5_Rejected'Access));
      Suite.Add_Test
        (Caller.Create ("PROXY-SOCKS5-007: malformed reply refused",
         Test_Socks5_Malformed'Access));
   end Add_Tests;

end Proxy_Tests;
