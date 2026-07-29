--  ex_raw_message -- submit a message the caller ALREADY has as serialized
--  RFC 5322 bytes, bypassing the typed message builder. The bytes are wrapped in
--  a Memory_Source; a Serialized_Message validates them and declares their
--  transport metadata; then the raw-source Submit path streams them against an
--  explicit envelope. Demonstrates the pre-serialized ingestion path and
--  structured result inspection. Deterministic (offline send reports
--  Connection_Failed).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Message_Sources.Serialized;
with Smtplib.Mime;
with Smtplib.Serialization;

with Support;                 use Support;

procedure Ex_Raw_Message is
   package Mem renames Smtplib.Message_Sources.Memory;
   package Serialized renames Smtplib.Message_Sources.Serialized;
   package MIME renames Smtplib.Mime;
   package Ser renames Smtplib.Serialization;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   Raw_Text : constant String :=
     "From: Alice <alice@example.com>" & CRLF
     & "To: Bob <bob@example.com>" & CRLF
     & "Subject: Raw and ready" & CRLF
     & "Date: Sun, 19 Jul 2026 10:00:00 +0000" & CRLF
     & "Message-ID: <raw@example.invalid>" & CRLF
     & "MIME-Version: 1.0" & CRLF
     & "Content-Type: text/plain; charset=us-ascii" & CRLF
     & CRLF
     & "Already serialized on the wire." & CRLF;

   Raw     : aliased constant Smtplib.Octet_Array := Bytes (Raw_Text);
   Raw_Src : aliased Mem.Memory_Source (Raw'Access);

   --  A small typed message supplies the serialization PLAN the retry driver
   --  consults (size class, repeatability); the raw Source above streams the
   --  actual bytes that go on the wire.
   Plan_Bytes : aliased constant Smtplib.Octet_Array := Bytes ("body");
   Plan_Src   : aliased Mem.Memory_Source (Plan_Bytes'Access);
   Plan_Tree  : constant MIME.Build_Result :=
     MIME.Make_Discrete
       (MIME.Text_Plain, MIME.CTE_7bit, Plan_Src'Unchecked_Access);
begin
   Heading ("raw serialized message");

   --  Validate the serialized bytes and read back their declared metadata.
   declare
      Ctx  : Clk.Operation_Context;
      SMsg : Serialized.Serialized_Message (Raw_Src'Unchecked_Access);
      VO   : Serialized.Validation_Outcome;
   begin
      Serialized.Build
        (SMsg, Serialized.Full, Ctx,
         Charset => Serialized.Ascii_Headers,
         Transport => Serialized.Seven_Bit, Result => VO);
      Put_Line ("  validation     : " & VO'Image);
      Put_Line ("  valid          : " & Boolean'Image (Serialized.Is_Valid (SMsg)));
      Put_Line
        ("  needs SMTPUTF8 : "
         & Boolean'Image (Serialized.Requires_Smtputf8 (SMsg)));
   end;

   --  Build the plan, then submit the raw source against an explicit envelope.
   declare
      Clock : Fixed_Clock;
      Ids   : Fixed_Ids;
      Bnd   : Fixed_Boundaries;
      B     : M.Message_Builder := M.New_Builder;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
      Added : M.Build_Outcome;
      PO    : Ser.Plan_Outcome;

      Bld  : Cfg.Configuration_Builder :=
        Cfg.Starttls_Submission ("smtp.example.com", "client.example");
      Rslv : aliased Offline_Resolver;
      Cnr  : aliased Offline_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      CR   : Cfg.Configuration_Result;
   begin
      M.Set_From
        (B, H.Append (H.Empty_Mailbox_List,
           Mailbox ("Alice <alice@example.com>")));
      M.Add_To (B, Address ("bob@example.com"), Added);
      M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("body")));
      M.Set_Mime_Root (B, MIME.Value (Plan_Tree));
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      PO := Ser.Plan (Msg);
      if not (M.Is_Success (O) and then Ser.Is_Success (PO)) then
         Put_Line ("  planning failed");
         return;
      end if;

      Cfg.Set_Runtime (Bld, Offline_Runtime (Rslv'Access, Cnr'Access));
      CR := Cfg.Finalize (Bld);
      if not Cfg.Is_Success (CR) then
         Put_Line ("  configuration did not finalize");
         return;
      end if;
      Sub.Submit
        (Cfg.Value (CR), Support.One_To ("<alice@example.com>", "<bob@example.com>"),
         Ser.Value (PO), Raw_Src, Ctx, Result);
      Print_Result (Result);
   end;
end Ex_Raw_Message;
