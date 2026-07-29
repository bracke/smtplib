--  ex_sealed_message -- seal a message into a byte-stable spool, then submit the
--  sealed bytes. Sealing serializes the message exactly once into a bounded
--  store; re-reads return the identical octets and NEVER re-serialize, refold a
--  header, regenerate a MIME boundary, or change a transfer encoding. That makes
--  the sealed message a repeatable source safe to retry, and the exact wire size
--  known. Demonstrates spooling / sealing and structured result inspection.
--  Deterministic (offline send reports Connection_Failed).
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;
with Smtplib.Serialization;
with Smtplib.Spooling;

with Support;                 use Support;

procedure Ex_Sealed_Message is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;
   package Ser renames Smtplib.Serialization;
   package Spl renames Smtplib.Spooling;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("Sealed once, sent byte-for-byte." & ASCII.LF);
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
   PO    : Ser.Plan_Outcome;

   Sealed : aliased Spl.Sealed_Message;
   SO     : Spl.Seal_Outcome;
begin
   Heading ("sealed message");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Sealed")));
   M.Set_Mime_Root (B, MIME.Value (Tree));
   M.Finalize (B, Clock, Ids, Bnd, Msg, O);
   PO := Ser.Plan (Msg);

   if not (M.Is_Success (O) and then Ser.Is_Success (PO)) then
      Put_Line ("  message did not finalize / plan");
      return;
   end if;

   --  Seal into a bounded in-memory spool (never touches disk).
   Spl.Seal
     (Message => Msg, Plan => Ser.Value (PO), Policy => Spl.Memory_Spool,
      Random => Support.Test_RNG, Sealed => Sealed, Outcome => SO);
   if not Spl.Is_Success (SO) then
      Put_Line ("  sealing failed");
      return;
   end if;
   Put_Line ("  sealed         : " & Boolean'Image (Spl.Is_Sealed (Sealed)));
   Put_Line
     ("  sealed size    :"
      & Smtplib.Octet_Count'Image (Spl.Sealed_Size (Sealed)) & " octets");
   Put_Line
     ("  file-backed    : " & Boolean'Image (Spl.Is_File_Backed (Sealed)));

   declare
      Bld  : Cfg.Configuration_Builder :=
        Cfg.Starttls_Submission ("smtp.example.com", "client.example");
      Rslv : aliased Offline_Resolver;
      Cnr  : aliased Offline_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      CR   : Cfg.Configuration_Result;
   begin
      --  Record the byte-stable spool policy on the configuration too.
      Cfg.Set_Spool (Bld, Spl.Memory_Spool);
      Cfg.Set_Runtime (Bld, Offline_Runtime (Rslv'Access, Cnr'Access));
      CR := Cfg.Finalize (Bld);
      if not Cfg.Is_Success (CR) then
         Put_Line ("  configuration did not finalize");
         return;
      end if;
      --  Submit the sealed message as the repeatable content source.
      Sub.Submit
        (Cfg.Value (CR),
         Support.One_To ("<alice@example.com>", "<bob@example.com>"),
         Ser.Value (PO), Sealed, Ctx, Result);
      Print_Result (Result);
   end;
end Ex_Sealed_Message;
