--  ex_connection_reuse -- configure bounded session reuse (the secure default)
--  and inspect the reusability the submission result reports. A reusable session
--  can carry a second transaction without a fresh connect/TLS/EHLO round trip.
--  Whether reuse actually happens needs a live session, so the reuse decision is
--  read from the result's Reusability classification. Deterministic (offline
--  send reports Connection_Failed, which classifies as Must_Reconnect).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;

with Support;                 use Support;

procedure Ex_Connection_Reuse is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("First of possibly several messages on one session." & ASCII.LF);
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
begin
   Heading ("connection reuse");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Reuse me")));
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
      --  Bounded reuse is the section-4 default; make it explicit here.
      Cfg.Set_Session_Reuse (Bld, Cfg.Bounded_Reuse);
      Cfg.Set_Runtime (Bld, Offline_Runtime (Rslv'Access, Cnr'Access));
      CR := Cfg.Finalize (Bld);
      if not Cfg.Is_Success (CR) then
         Put_Line ("  configuration did not finalize");
         return;
      end if;
      Put_Line
        ("  reuse policy   : " & Cfg.Session_Reuse (Cfg.Value (CR))'Image);
      Sub.Submit_Message (Cfg.Value (CR), Msg, Ctx, Result);

      --  The result classifies whether the session may be reused. After a
      --  successful live transaction this would be Reusable / Reusable_After_
      --  Reset; a session pool (see ex_session_pool) keeps such sessions warm.
      Put_Line
        ("  session reuse  : " & Sub.Reusability (Result)'Image);
      Print_Result (Result);
   end;
end Ex_Connection_Reuse;
