--  ex_multiple_recipients -- address one message to several recipients and let
--  the typed-message submit DERIVE the transaction envelope from the header
--  recipients. Demonstrates that one message maps to one envelope with many
--  forward paths, and that the result carries that envelope. Deterministic
--  (offline send reports Connection_Failed; the derived envelope is still
--  visible in the result).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;

with Support;                 use Support;

procedure Ex_Multiple_Recipients is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("A note for the whole team." & ASCII.LF);
   Src   : aliased Mem.Memory_Source (Body_Bytes'Access);
   Tree  : constant MIME.Build_Result :=
     MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit, Src'Unchecked_Access);

   Clock : Fixed_Clock;
   Ids   : Fixed_Ids;
   Bnd   : Fixed_Boundaries;
   B     : M.Message_Builder := M.New_Builder;
   Msg   : M.Finalized_Message;
   O     : M.Build_Outcome;
   R1, R2, R3 : M.Build_Outcome;
begin
   Heading ("multiple recipients");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), R1);
   M.Add_To (B, Address ("carol@example.com"), R2);
   M.Add_To (B, Address ("dave@example.com"), R3);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Team note")));
   M.Set_Mime_Root (B, MIME.Value (Tree));
   M.Finalize (B, Clock, Ids, Bnd, Msg, O);

   if not (M.Is_Success (R1) and then M.Is_Success (R2)
           and then M.Is_Success (R3) and then M.Is_Success (O))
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

      --  The envelope derived from the To header carries all three recipients,
      --  even though the offline send never reached a transaction.
      Put_Line
        ("  envelope rcpts :"
         & Natural'Image (Env.Recipient_Count (Sub.Envelope (Result))));
      Print_Result (Result);
   end;
end Ex_Multiple_Recipients;
