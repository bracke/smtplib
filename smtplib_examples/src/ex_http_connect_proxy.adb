--  ex_http_connect_proxy -- route the SMTP connection through an HTTP CONNECT
--  proxy. The proxy's own transport is TLS-secured (Implicit_Tls) and no
--  Basic-over-cleartext opt-in is taken, so the configuration carries no unsafe
--  choice. Demonstrates HTTP CONNECT proxy configuration and result inspection.
--  Deterministic (offline send reports Connection_Failed).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;
with Smtplib.Network;
with Smtplib.Proxies;

with Support;                 use Support;

procedure Ex_Http_Connect_Proxy is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;
   package Px renames Smtplib.Proxies;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("Delivered by way of an HTTP CONNECT proxy." & ASCII.LF);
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

   --  A TLS-secured proxy transport: credentials, if any, travel encrypted, so
   --  no Basic-over-cleartext opt-in is needed and none is taken.
   Proxy : constant Px.Proxy_Settings :=
     Px.Make_Proxy_Settings
       (Kind => Px.Http_Connect, Host => "proxy.example", Port => 8080,
        Transport_Security => Smtplib.Network.Implicit_Tls);
begin
   Heading ("HTTP CONNECT proxy");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Via HTTP CONNECT")));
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
      Put_Line
        ("  unsafe choices : "
         & Boolean'Image (Cfg.Has_Unsafe_Choices (Cfg.Value (CR)))
         & " (proxy TLS secured; no cleartext-Basic opt-in)");
      Sub.Submit_Message (Cfg.Value (CR), Msg, Ctx, Result);
      Print_Result (Result);
   end;
end Ex_Http_Connect_Proxy;
