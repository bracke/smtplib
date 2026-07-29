--  ex_async -- submit a message asynchronously. The message is sealed into a
--  heap-owned, byte-stable source whose ownership transfers to a bounded
--  executor; a worker task runs the ordinary synchronous submission and the
--  caller polls a handle for the terminal state and the structured result.
--  Demonstrates the async wrapper, ownership transfer, and result inspection.
--  Deterministic: the worker submits OFFLINE, so the handle settles Failed with
--  a Connection_Failed result -- inspected, never reduced to a Boolean.
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Async;
with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;
with Smtplib.Serialization;
with Smtplib.Spooling;

with Support;                 use Support;

procedure Ex_Async is
   package Asy renames Smtplib.Async;
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;
   package Ser renames Smtplib.Serialization;
   package Spl renames Smtplib.Spooling;

   use type Asy.Owned_Message;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("An asynchronously submitted message." & ASCII.LF);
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

   Exec : aliased Asy.Executor;
   Rslv : aliased Offline_Resolver;
   Cnr  : aliased Offline_Connector;
begin
   Heading ("asynchronous submission");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Async hello")));
   M.Set_Mime_Root (B, MIME.Value (Tree));
   M.Finalize (B, Clock, Ids, Bnd, Msg, O);
   PO := Ser.Plan (Msg);

   if not (M.Is_Success (O) and then Ser.Is_Success (PO)) then
      Put_Line ("  message did not finalize / plan");
      return;
   end if;

   Asy.Start (Exec, Worker_Count => 1, Max_Queue => 4);
   declare
      Bld  : Cfg.Configuration_Builder :=
        Cfg.Starttls_Submission ("smtp.example.com", "client.example");
      CR   : Cfg.Configuration_Result;
      --  Seal the message into a heap-owned, byte-stable source. Its ownership
      --  transfers to the executor on acceptance (the caller's handle is
      --  nulled), so the worker owns self-contained bytes -- no caller-stack
      --  aliasing.
      Sealed  : Asy.Owned_Message := new Spl.Sealed_Message;
      Seal_Out : Spl.Seal_Outcome;
      Handle  : Asy.Submission_Handle;
      Accepted : Boolean;
   begin
      Cfg.Set_Runtime (Bld, Offline_Runtime (Rslv'Access, Cnr'Access));
      CR := Cfg.Finalize (Bld);
      if not Cfg.Is_Success (CR) then
         Put_Line ("  configuration did not finalize");
         Asy.Shutdown (Exec);
         return;
      end if;

      Spl.Seal
        (Message => Msg, Plan => Ser.Value (PO), Policy => Spl.Memory_Spool,
         Random => Support.Test_RNG, Sealed => Sealed.all, Outcome => Seal_Out);
      if not Spl.Is_Success (Seal_Out) then
         Put_Line ("  seal failed");
         Asy.Shutdown (Exec);
         return;
      end if;

      Asy.Submit_Async
        (Exec, Cfg.Value (CR),
         Support.One_To ("<alice@example.com>", "<bob@example.com>"),
         Ser.Value (PO), Sealed, Handle, Accepted);
      Put_Line ("  accepted       : " & Boolean'Image (Accepted));
      Put_Line
        ("  ownership moved: " & Boolean'Image (Sealed = null));

      if Accepted then
         Asy.Wait (Handle);
         Put_Line ("  handle status  : " & Asy.Status (Handle)'Image);
         Print_Result (Asy.Result (Handle));
         Asy.Release (Handle);
      end if;
   end;

   Asy.Shutdown (Exec);
   Put_Line ("  executor down  : " & Boolean'Image (Asy.Is_Shut_Down (Exec)));
end Ex_Async;
