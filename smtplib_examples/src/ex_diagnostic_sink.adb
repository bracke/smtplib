--  ex_diagnostic_sink -- attach a CUSTOM diagnostic sink (and a progress sink)
--  to the runtime and watch the submission's lifecycle events flow through it.
--  Each event is already privacy-redacted before it reaches the sink (the sink
--  never redacts); this example just prints each event's kind, phase, and
--  fields, proving the diagnostics + progress wiring is live. Deterministic:
--  even the OFFLINE submit emits real events (a connection attempt and its
--  failure), which the sink prints as they happen.
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Diagnostics;
with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;

with Support;                 use Support;

procedure Ex_Diagnostic_Sink is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;
   package Diag renames Smtplib.Diagnostics;

   --  A diagnostic sink that prints every event it is handed.
   type Printing_Diag is limited new Ext.Diagnostic_Sink with record
      Count : Natural := 0;
   end record;
   overriding procedure Emit
     (Sink : in out Printing_Diag; Event : Diag.Event);
   overriding procedure Emit
     (Sink : in out Printing_Diag; Event : Diag.Event) is
   begin
      Sink.Count := Sink.Count + 1;
      Put_Line
        ("    [diag] kind=" & Diag.Kind (Event)'Image
         & " phase=" & Diag.Phase (Event)'Image
         & " fields=" & Natural'Image (Diag.Field_Count (Event)));
      for I in 1 .. Diag.Field_Count (Event) loop
         Put_Line
           ("           " & Diag.Field_Name (Event, I)
            & "=" & Diag.Field_Value (Event, I));
      end loop;
   end Emit;

   --  A progress sink that prints each non-sensitive phase update.
   type Printing_Prog is limited new Ext.Progress_Sink with null record;
   overriding procedure Report
     (Sink : in out Printing_Prog; Update : Ext.Progress_Update);
   overriding procedure Report
     (Sink : in out Printing_Prog; Update : Ext.Progress_Update) is
      pragma Unreferenced (Sink);
   begin
      Put_Line ("    [prog] phase=" & Update.Phase'Image);
   end Report;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("Watch the lifecycle events." & ASCII.LF);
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

   Diag_Sink : aliased Printing_Diag;
   Prog_Sink : aliased Printing_Prog;
begin
   Heading ("custom diagnostic sink");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Observed")));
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
      Cfg.Set_Runtime
        (Bld,
         Offline_Runtime
           (Rslv'Access, Cnr'Access,
            Diagnostics => Diag_Sink'Access, Progress => Prog_Sink'Access));
      CR := Cfg.Finalize (Bld);
      if not Cfg.Is_Success (CR) then
         Put_Line ("  configuration did not finalize");
         return;
      end if;
      Put_Line ("  emitted events (redacted before the sink sees them):");
      Sub.Submit_Message (Cfg.Value (CR), Msg, Ctx, Result);
      Put_Line
        ("  total diagnostic events seen:" & Natural'Image (Diag_Sink.Count));
      Print_Result (Result);
   end;
end Ex_Diagnostic_Sink;
