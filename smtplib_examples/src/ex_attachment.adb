--  ex_attachment -- build a multipart/mixed message with a text body and a
--  file attachment (a base64-encoded octet-stream part with an Attachment
--  disposition and a presentation filename), then inspect the structured result
--  of an offline submission. Demonstrates dispositions and attachment counting.
--  Deterministic (offline send reports Connection_Failed).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;

with Support;                 use Support;

procedure Ex_Attachment is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("Please find the attachment below." & ASCII.LF);
   File_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("id,amount" & ASCII.LF & "1,42" & ASCII.LF);
   Body_Src : aliased Mem.Memory_Source (Body_Bytes'Access);
   File_Src : aliased Mem.Memory_Source (File_Bytes'Access);

   Text_Part : constant MIME.Build_Result :=
     MIME.Make_Discrete
       (MIME.Text_Plain, MIME.CTE_7bit, Body_Src'Unchecked_Access);

   --  The attachment: an octet-stream, base64-encoded, marked as an attachment
   --  with a presentation-only filename (never a filesystem path).
   Attach_Disp : constant MIME.Content_Disposition :=
     MIME.Value
       (MIME.Make_Disposition
          (MIME.Attachment, Filename => "report.csv"));
   Attach_Part : constant MIME.Build_Result :=
     MIME.Make_Discrete
       (MIME.Application_Octet_Stream, MIME.CTE_Base64,
        File_Src'Unchecked_Access, Disposition => Attach_Disp);

   Mixed : constant MIME.Build_Result :=
     MIME.Make_Multipart
       (MIME.Multipart_Mixed,
        [MIME.Value (Text_Part), MIME.Value (Attach_Part)]);

   Clock : Fixed_Clock;
   Ids   : Fixed_Ids;
   Bnd   : Fixed_Boundaries;
   B     : M.Message_Builder := M.New_Builder;
   Msg   : M.Finalized_Message;
   O     : M.Build_Outcome;
   Added : M.Build_Outcome;
begin
   Heading ("attachment");

   if not (MIME.Is_Success (Text_Part) and then MIME.Is_Success (Attach_Part)
           and then MIME.Is_Success (Mixed))
   then
      Put_Line ("  MIME tree did not build");
      return;
   end if;
   Put_Line
     ("  attachments    :"
      & Natural'Image (MIME.Attachment_Count (MIME.Value (Mixed))));

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Monthly report")));
   M.Set_Mime_Root (B, MIME.Value (Mixed));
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
end Ex_Attachment;
