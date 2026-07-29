--  ex_cancellation -- honour a cancellation token. A submission consults the
--  operation context's cancellation token at every blocking boundary; with an
--  already-tripped token the retry driver refuses to try again and records the
--  Stop_Cancelled decision, so the run halts after a single attempt instead of
--  exhausting the retry budget. Demonstrates cooperative cancellation and
--  structured result inspection (the per-attempt decision, not just the
--  outcome). Deterministic (offline).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;

with Support;                 use Support;

procedure Ex_Cancellation is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;

   --  A cancellation token that is already tripped.
   type Tripped_Token is limited new Clk.Cancellation_Token with null record;
   overriding function Is_Cancelled (Token : Tripped_Token) return Boolean;
   overriding function Is_Cancelled (Token : Tripped_Token) return Boolean is
      pragma Unreferenced (Token);
   begin
      return True;
   end Is_Cancelled;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("This send will be cancelled." & ASCII.LF);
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

   Tok : aliased Tripped_Token;
begin
   Heading ("cancellation");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Cancel me")));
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
      --  The context carries the already-tripped cancellation token.
      Ctx  : constant Clk.Operation_Context :=
        Clk.Make_Context (Cancel => Tok'Access);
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

      --  The async API (see ex_async) additionally exposes Async.Cancel to stop
      --  a queued or in-flight submission through its handle.
      Print_Result (Result);
   end;
end Ex_Cancellation;
