--  ex_inline_resources -- build a multipart/related message: an HTML body that
--  references an inline image by its Content-ID (cid:), plus the image part
--  itself carried inline (not as a download attachment). Demonstrates
--  Content-IDs, the Inline disposition, and the related-root selection.
--  Deterministic (offline send reports Connection_Failed).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;

with Support;                 use Support;

procedure Ex_Inline_Resources is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;

   Html_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("<p>Logo: <img src=""cid:logo@example.com""></p>" & ASCII.LF);
   --  A stand-in for real image octets (kept tiny for the example).
   Img_Bytes  : aliased constant Smtplib.Octet_Array :=
     [16#89#, 16#50#, 16#4E#, 16#47#, 16#0D#, 16#0A#, 16#1A#, 16#0A#];
   Html_Src : aliased Mem.Memory_Source (Html_Bytes'Access);
   Img_Src  : aliased Mem.Memory_Source (Img_Bytes'Access);

   Html_Part : constant MIME.Build_Result :=
     MIME.Make_Discrete
       (MIME.Text_Html, MIME.CTE_7bit, Html_Src'Unchecked_Access);

   --  The inline image: image/png, base64, dispositioned Inline, and named by a
   --  Content-ID so the HTML's cid: reference resolves to it.
   Png : constant MIME.Media_Type :=
     MIME.Value (MIME.Make_Media_Type ("image", "png"));
   Inline_Disp : constant MIME.Content_Disposition :=
     MIME.Value (MIME.Make_Disposition (MIME.Inline, Filename => "logo.png"));
   Img_Part : constant MIME.Build_Result :=
     MIME.Make_Discrete
       (Png, MIME.CTE_Base64, Img_Src'Unchecked_Access,
        Disposition => Inline_Disp, Content_Id => "logo@example.com");

   --  multipart/related: the HTML root first, then the resources it references.
   Related : constant MIME.Build_Result :=
     MIME.Make_Multipart
       (MIME.Multipart_Related,
        [MIME.Value (Html_Part), MIME.Value (Img_Part)]);

   Clock : Fixed_Clock;
   Ids   : Fixed_Ids;
   Bnd   : Fixed_Boundaries;
   B     : M.Message_Builder := M.New_Builder;
   Msg   : M.Finalized_Message;
   O     : M.Build_Outcome;
   Added : M.Build_Outcome;
begin
   Heading ("inline resources");

   if not (MIME.Is_Success (Html_Part) and then MIME.Is_Success (Img_Part)
           and then MIME.Is_Success (Related))
   then
      Put_Line ("  MIME tree did not build");
      return;
   end if;
   --  The image is inline, so it is NOT counted as a download attachment.
   Put_Line
     ("  attachments    :"
      & Natural'Image (MIME.Attachment_Count (MIME.Value (Related)))
      & " (the inline image is not an attachment)");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("With an inline logo")));
   M.Set_Mime_Root (B, MIME.Value (Related));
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
end Ex_Inline_Resources;
