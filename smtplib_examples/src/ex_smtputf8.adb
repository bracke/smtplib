--  ex_smtputf8 -- address an envelope to an internationalized recipient whose
--  local part carries non-ASCII UTF-8 octets. Such an address requires the
--  SMTPUTF8 extension; the library detects this (Requires_Smtputf8) and, with
--  the default Utf8_Auto policy, announces SMTPUTF8 only when a real message
--  needs it. Demonstrates internationalized addressing and the requirement
--  detection. Deterministic (offline send reports Connection_Failed).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;

with Support;                 use Support;

procedure Ex_Smtputf8 is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;

   --  A UTF-8 local part "jorg" with the o replaced by U+00F6, built from
   --  explicit octets so the source stays pure ASCII.
   U_Local : constant String :=
     "j" & Character'Val (16#C3#) & Character'Val (16#B6#) & "rg";
   Rcpt_Text : constant String := "<" & U_Local & "@example.com>";

   --  Unicode addresses are accepted only when the parse opts in.
   U_Opts : constant A.Parse_Options := (Allow_Unicode => True, others => <>);

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("A message for an internationalized address." & ASCII.LF);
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
   Heading ("SMTPUTF8");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("International hello")));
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

      FPR : constant A.Forward_Path_Result :=
        A.Parse_Forward_Path (Rcpt_Text, U_Opts);
      E0  : constant Env.Envelope :=
        Env.Create_Envelope (A.Value (A.Parse_Reverse_Path ("<alice@example.com>")));
   begin
      if not A.Is_Success (FPR) then
         Put_Line ("  internationalized recipient did not parse");
         return;
      end if;
      Put_Line
        ("  recipient      : " & A.Serialize (A.Value (FPR)));
      Put_Line
        ("  needs SMTPUTF8 : "
         & Boolean'Image
             (A.Requires_Smtputf8 (A.Mailbox (A.Value (FPR)))));

      declare
         AR : constant Env.Add_Result :=
           Env.Add_Recipient (E0, A.Value (FPR));
      begin
         if not Env.Is_Success (AR) then
            Put_Line ("  envelope did not build");
            return;
         end if;
         Cfg.Set_Runtime (Bld, Offline_Runtime (Rslv'Access, Cnr'Access));
         CR := Cfg.Finalize (Bld);
         if not Cfg.Is_Success (CR) then
            Put_Line ("  configuration did not finalize");
            return;
         end if;
         Sub.Submit_Message (Cfg.Value (CR), Msg, Env.Value (AR), Ctx, Result);
         Print_Result (Result);
      end;
   end;
end Ex_Smtputf8;
