--  ex_basic_text -- build a plain text/plain message, derive its envelope,
--  plan and serialize it, and inspect the structured result of an (offline)
--  submission. Demonstrates: the secure convenience constructor, typed message
--  building, envelope-vs-message, and result inspection. Deterministic; runs
--  without a network (the send is offline and reports Connection_Failed).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;
with Smtplib.Network.Clocks;
with Smtplib.Serialization;
with Smtplib.Serialization.Sinks;

with Support;                 use Support;

procedure Ex_Basic_Text is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;
   package Ser renames Smtplib.Serialization;
   package Sinks renames Smtplib.Serialization.Sinks;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("Hello from smtplib -- this is a plain text message." & ASCII.LF);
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
   Heading ("basic text message");

   --  Build the finalized (immutable) message.
   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Hello")));
   M.Set_Mime_Root (B, MIME.Value (Tree));
   M.Finalize (B, Clock, Ids, Bnd, Msg, O);

   if not M.Is_Success (O) then
      Put_Line ("  message did not finalize");
      return;
   end if;

   --  The envelope (the SMTP routing identity) is DERIVED from the message
   --  headers here; it is a separate concept from the message content.
   declare
      Plan : constant Ser.Plan_Outcome := Ser.Plan (Msg);
   begin
      if not Ser.Is_Success (Plan) then
         Put_Line ("  planning failed");
         return;
      end if;
      Print_Plan (Ser.Value (Plan));

      --  Serialize into a counting sink to show the exact wire size.
      declare
         Counter : Sinks.Counting_Sink;
         SO      : Ser.Serialize_Outcome;
      begin
         Ser.Serialize
           (Msg, Ser.Value (Plan), Counter, Ser.Default_Context, SO);
         Put_Line
           ("  wire octets    :"
            & Smtplib.Octet_Count'Image (Sinks.Count (Counter)));
      end;
   end;

   --  Offline submission: build a secure STARTTLS configuration, attempt the
   --  send with the offline backends, and INSPECT the structured result.
   declare
      Bld : Cfg.Configuration_Builder :=
        Cfg.Starttls_Submission ("smtp.example.com", "client.example");
      Rslv : aliased Offline_Resolver;
      Cnr  : aliased Offline_Connector;
      Ctx  : Smtplib.Network.Clocks.Operation_Context;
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
end Ex_Basic_Text;
