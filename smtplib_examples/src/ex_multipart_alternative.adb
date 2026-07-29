--  ex_multipart_alternative -- build a multipart/alternative message carrying a
--  plain-text and an HTML representation of the same content (least rich first,
--  most rich last), plan it, and inspect the structured result of an offline
--  submission. Demonstrates typed MIME tree building and the transport
--  requirement mapping. Deterministic (offline send reports Connection_Failed).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;

with Support;                 use Support;

procedure Ex_Multipart_Alternative is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;

   Plain_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("Hello in plain text." & ASCII.LF);
   Html_Bytes  : aliased constant Smtplib.Octet_Array :=
     Bytes ("<p>Hello in <b>HTML</b>.</p>" & ASCII.LF);
   Plain_Src : aliased Mem.Memory_Source (Plain_Bytes'Access);
   Html_Src  : aliased Mem.Memory_Source (Html_Bytes'Access);

   Plain : constant MIME.Build_Result :=
     MIME.Make_Discrete
       (MIME.Text_Plain, MIME.CTE_7bit, Plain_Src'Unchecked_Access);
   Html  : constant MIME.Build_Result :=
     MIME.Make_Discrete
       (MIME.Text_Html, MIME.CTE_7bit, Html_Src'Unchecked_Access);
   --  Alternatives are ordered least rich to most rich; HTML is preferred.
   Alt   : constant MIME.Build_Result :=
     MIME.Make_Multipart
       (MIME.Multipart_Alternative,
        [MIME.Value (Plain), MIME.Value (Html)]);

   Clock : Fixed_Clock;
   Ids   : Fixed_Ids;
   Bnd   : Fixed_Boundaries;
   B     : M.Message_Builder := M.New_Builder;
   Msg   : M.Finalized_Message;
   O     : M.Build_Outcome;
   Added : M.Build_Outcome;
begin
   Heading ("multipart alternative");

   if not (MIME.Is_Success (Plain) and then MIME.Is_Success (Html)
           and then MIME.Is_Success (Alt))
   then
      Put_Line ("  MIME tree did not build");
      return;
   end if;

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Two representations")));
   M.Set_Mime_Root (B, MIME.Value (Alt));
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
      Cfg.Set_Runtime (Bld, Offline_Runtime (Rslv'Access, Cnr'Access));
      CR := Cfg.Finalize (Bld);
      if not Cfg.Is_Success (CR) then
         Put_Line ("  configuration did not finalize");
         return;
      end if;
      Sub.Submit_Message (Cfg.Value (CR), Msg, Ctx, Result);
      Print_Result (Result);
   end;
end Ex_Multipart_Alternative;
