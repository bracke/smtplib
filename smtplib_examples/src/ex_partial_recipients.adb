--  ex_partial_recipients -- OPT-IN-LIVE. Address one message to several
--  recipients and show how a PARTIAL acceptance is inspected: some recipients
--  accepted, others rejected in the same transaction. A partial outcome can
--  only actually happen against a live server that accepts some RCPTs and
--  rejects others, so a real run needs caller-supplied network + TLS backends.
--  Here the send runs OFFLINE (Connection_Failed) and the example shows the
--  per-recipient inspection path that would surface Sub_Partial with a mix of
--  Txn.Accepted and Txn.Perm_Rejected / Txn.Temp_Rejected recipient statuses.
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;
with Smtplib.Transactions;

with Support;                 use Support;

procedure Ex_Partial_Recipients is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;
   package Txn renames Smtplib.Transactions;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("A note that may not reach everyone." & ASCII.LF);
   Src   : aliased Mem.Memory_Source (Body_Bytes'Access);
   Tree  : constant MIME.Build_Result :=
     MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit, Src'Unchecked_Access);

   Clock : Fixed_Clock;
   Ids   : Fixed_Ids;
   Bnd   : Fixed_Boundaries;
   B     : M.Message_Builder := M.New_Builder;
   Msg   : M.Finalized_Message;
   O     : M.Build_Outcome;
   R1, R2 : M.Build_Outcome;
begin
   Heading ("partial recipient acceptance (opt-in-live)");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("valid@example.com"), R1);
   M.Add_To (B, Address ("does-not-exist@example.com"), R2);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Broadcast")));
   M.Set_Mime_Root (B, MIME.Value (Tree));
   M.Finalize (B, Clock, Ids, Bnd, Msg, O);

   if not (M.Is_Success (R1) and then M.Is_Success (R2)
           and then M.Is_Success (O))
   then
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

      --  With a live server the outcome could be Sub_Partial; each recipient
      --  then carries its own Txn.Recipient_Status. Print_Result already walks
      --  the per-recipient results; a partial acceptance is NOT retried
      --  wholesale (that would risk duplicate delivery to the accepted ones).
      Put_Line
        ("  (a live run could report " & Sub.Sub_Partial'Image
         & " with recipient statuses in {" & Txn.Accepted'Image & ", "
         & Txn.Perm_Rejected'Image & "})");
      Print_Result (Result);
   end;
end Ex_Partial_Recipients;
