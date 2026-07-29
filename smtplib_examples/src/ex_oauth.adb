--  ex_oauth -- authenticate with an OAuth 2.0 bearer token (XOAUTH2). The token
--  is NEVER embedded in the program: it is supplied on demand by a credential
--  provider that reads SMTP_OAUTH_TOKEN (and SMTP_USERNAME) from the
--  environment. Authentication runs only after the STARTTLS upgrade, over a
--  verified channel. Demonstrates OAuth submission and credential providers.
--  Deterministic (offline send reports Connection_Failed before any exchange).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;

with Support;                 use Support;

procedure Ex_Oauth is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("Authenticated with an OAuth bearer token." & ASCII.LF);
   Src   : aliased Mem.Memory_Source (Body_Bytes'Access);
   Tree  : constant MIME.Build_Result :=
     MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit, Src'Unchecked_Access);

   Clock : Fixed_Clock;
   Ids   : Fixed_Ids;
   Bnd   : Fixed_Boundaries;
   B     : M.Message_Builder := M.New_Builder;
   Msg   : M.Finalized_Message;
   O     : M.Build_Outcome;
   Added : M.Build_Outcome;

   --  The environment-backed provider: it supplies the bearer token from
   --  SMTP_OAUTH_TOKEN and never carries a literal secret.
   Creds : aliased Env_Credentials;
begin
   Heading ("OAuth submission");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("OAuth hello")));
   M.Set_Mime_Root (B, MIME.Value (Tree));
   M.Finalize (B, Clock, Ids, Bnd, Msg, O);

   if not M.Is_Success (O) then
      Put_Line ("  message did not finalize");
      return;
   end if;

   declare
      --  Require an OAuth (bearer-token) mechanism for the exchange.
      Bld  : Cfg.Configuration_Builder :=
        Cfg.Starttls_Submission
          ("smtp.example.com", "client.example",
           Auth_Policy => Auth.Require_Mechanism (Auth.Mech_Xoauth2));
      Rslv : aliased Offline_Resolver;
      Cnr  : aliased Offline_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      CR   : Cfg.Configuration_Result;
   begin
      Cfg.Set_Runtime
        (Bld, Offline_Runtime (Rslv'Access, Cnr'Access, Provider => Creds'Access));
      CR := Cfg.Finalize (Bld);
      if not Cfg.Is_Success (CR) then
         Put_Line ("  configuration did not finalize");
         return;
      end if;
      Put_Line
        ("  auto auth      : "
         & Boolean'Image (Cfg.Auto_Authenticate (Cfg.Value (CR)))
         & " (token from SMTP_OAUTH_TOKEN, never a literal)");
      Sub.Submit_Message (Cfg.Value (CR), Msg, Ctx, Result);
      Print_Result (Result);
   end;
end Ex_Oauth;
