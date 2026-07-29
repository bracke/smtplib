--  ex_socks5_proxy -- route the SMTP connection through a SOCKS5 proxy. The
--  proxy settings name the intermediary and ask the proxy to resolve the target
--  domain (Proxy_Dns). The SMTP server's own TLS stays separate from the proxy's
--  transport security. Demonstrates proxy configuration and result inspection.
--  Deterministic (offline send reports Connection_Failed).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;
with Smtplib.Proxies;

with Support;                 use Support;

procedure Ex_Socks5_Proxy is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;
   package Px renames Smtplib.Proxies;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("Delivered by way of a SOCKS5 proxy." & ASCII.LF);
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

   --  Let the proxy resolve the destination name (Proxy_Dns): the client never
   --  leaks the target's DNS lookup.
   Proxy : constant Px.Proxy_Settings :=
     Px.Make_Proxy_Settings
       (Kind => Px.Socks5, Host => "socks.example", Port => 1080,
        Dns => Px.Proxy_Dns);
begin
   Heading ("SOCKS5 proxy");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Via SOCKS5")));
   M.Set_Mime_Root (B, MIME.Value (Tree));
   M.Finalize (B, Clock, Ids, Bnd, Msg, O);

   if not M.Is_Success (O) then
      Put_Line ("  message did not finalize");
      return;
   end if;

   declare
      Bld  : Cfg.Configuration_Builder :=
        Cfg.Starttls_Submission ("smtp.example.com", "client.example");
      Rslv : aliased Offline_Resolver;
      Cnr  : aliased Offline_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      CR   : Cfg.Configuration_Result;
   begin
      Cfg.Set_Proxy (Bld, Proxy);
      Cfg.Set_Runtime (Bld, Offline_Runtime (Rslv'Access, Cnr'Access));
      CR := Cfg.Finalize (Bld);
      if not Cfg.Is_Success (CR) then
         Put_Line ("  configuration did not finalize");
         return;
      end if;
      Put_Line
        ("  proxy          : " & Px.Kind (Cfg.Proxy (Cfg.Value (CR)))'Image
         & " via " & Px.Host (Cfg.Proxy (Cfg.Value (CR))));
      Sub.Submit_Message (Cfg.Value (CR), Msg, Ctx, Result);
      Print_Result (Result);
   end;
end Ex_Socks5_Proxy;
