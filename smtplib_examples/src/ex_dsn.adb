--  ex_dsn -- request Delivery Status Notifications. Build an explicit envelope
--  carrying envelope-wide options (RET=FULL to return the whole message on a
--  bounce, and an ENVID correlation id) and per-recipient NOTIFY conditions
--  (notify on FAILURE and DELAY), then submit the message against that envelope.
--  Demonstrates the DSN model and structured result inspection. Deterministic
--  (offline send reports Connection_Failed; the DSN request is still shown).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;

with Support;                 use Support;

procedure Ex_Dsn is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("Please confirm receipt." & ASCII.LF);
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

   --  Envelope-wide DSN options: return the full message on a bounce, plus an
   --  envelope identifier to correlate any later notification.
   Env_Opts : constant Env.Envelope_Options :=
     (Return_Content => Env.Return_Full,
      Envid => Env.Value (Env.Make_Envelope_Id ("job-2026-07-19-0001")));

   --  Per-recipient NOTIFY: ask for a notification on failure and on delay.
   Notify_Sel : constant Env.Notify_Selection :=
     [Env.Notify_Failure => True, Env.Notify_Delay => True, others => False];
   Rcpt_Opts : constant Env.Recipient_Options :=
     (Notify => Env.Value (Env.Make_Notification (Notify_Sel)),
      Orcpt  => Env.No_Original_Recipient);
begin
   Heading ("DSN (delivery status notifications)");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Please confirm")));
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

      E0 : constant Env.Envelope :=
        Env.Create_Envelope
          (A.Value (A.Parse_Reverse_Path ("<alice@example.com>")), Env_Opts);
      AR : constant Env.Add_Result :=
        Env.Add_Recipient
          (E0, A.Value (A.Parse_Forward_Path ("<bob@example.com>")), Rcpt_Opts);
   begin
      if not Env.Is_Success (AR) then
         Put_Line ("  envelope did not build");
         return;
      end if;

      Put_Line ("  RET            : " & Env.Options (E0).Return_Content'Image);
      Put_Line
        ("  NOTIFY         : "
         & Env.To_Parameter
             (Env.Options (Env.Recipient (Env.Value (AR), 1)).Notify));

      Cfg.Set_Runtime (Bld, Offline_Runtime (Rslv'Access, Cnr'Access));
      CR := Cfg.Finalize (Bld);
      if not Cfg.Is_Success (CR) then
         Put_Line ("  configuration did not finalize");
         return;
      end if;
      Sub.Submit_Message (Cfg.Value (CR), Msg, Env.Value (AR), Ctx, Result);
      Print_Result (Result);
   end;
end Ex_Dsn;
