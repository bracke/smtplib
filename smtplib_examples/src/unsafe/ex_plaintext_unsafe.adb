--  ============================================================================
--  UNSAFE EXAMPLE -- FOR DEMONSTRATION ONLY. DO NOT COPY INTO PRODUCTION.
--
--  This example DISABLES TLS certificate verification. That removes the only
--  protection against an active man-in-the-middle attacker: any party on the
--  network path can then impersonate the server and read or alter the mail. It
--  exists solely to show that the library makes such a choice DELIBERATE and
--  TRACEABLE -- it is reachable only by naming Smtplib.Tls.Unsafe, and the
--  resulting configuration records the Tls_Without_Verification unsafe choice,
--  which is surfaced all the way into the submission result. The secure
--  examples (ex_starttls, ex_implicit_tls) are what real code should follow.
--  ============================================================================
with Ada.Text_IO;             use Ada.Text_IO;

with Smtplib.Message_Sources.Memory;
with Smtplib.Mime;
with Smtplib.Network;
with Smtplib.Tls;
with Smtplib.Tls.Unsafe;
with Smtplib.Unsafe;

with Support;                 use Support;

procedure Ex_Plaintext_Unsafe is
   package Mem renames Smtplib.Message_Sources.Memory;
   package MIME renames Smtplib.Mime;
   package Net renames Smtplib.Network;
   package Tls renames Smtplib.Tls;
   package U renames Smtplib.Unsafe;

   Body_Bytes : aliased constant Smtplib.Octet_Array :=
     Bytes ("Sent WITHOUT TLS verification -- unsafe demo." & ASCII.LF);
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
   Heading ("UNSAFE: TLS without verification (demonstration only)");
   Put_Line ("  !! TLS certificate verification is DISABLED for this send !!");

   M.Set_From
     (B, H.Append (H.Empty_Mailbox_List,
        Mailbox ("Alice <alice@example.com>")));
   M.Add_To (B, Address ("bob@example.com"), Added);
   M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Unsafe demo")));
   M.Set_Mime_Root (B, MIME.Value (Tree));
   M.Finalize (B, Clock, Ids, Bnd, Msg, O);

   if not M.Is_Success (O) then
      Put_Line ("  message did not finalize");
      return;
   end if;

   declare
      Bld  : Cfg.Configuration_Builder := Cfg.New_Builder;
      Rslv : aliased Offline_Resolver;
      Cnr  : aliased Offline_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      CR   : Cfg.Configuration_Result;
   begin
      Cfg.Set_Endpoint
        (Bld, Net.Make_Endpoint
           ("smtp.example.com", 587, Net.Starttls, "client.example"));
      --  The ONLY way to obtain verification-off settings: naming Tls.Unsafe.
      --  The token Tls_Without_Verification is recorded in the settings.
      Cfg.Set_Tls
        (Bld,
         Tls.Unsafe.Settings_Without_Verification (Security => Net.Starttls),
         Starttls => Tls.Required);
      Cfg.Set_Runtime (Bld, Offline_Runtime (Rslv'Access, Cnr'Access));
      CR := Cfg.Finalize (Bld);
      if not Cfg.Is_Success (CR) then
         Put_Line ("  configuration did not finalize");
         return;
      end if;

      Put_Line
        ("  has unsafe     : "
         & Boolean'Image (Cfg.Has_Unsafe_Choices (Cfg.Value (CR))));
      Put_Line ("  unsafe choices in effect:");
      declare
         Choices : constant U.Unsafe_Choice_Set :=
           Cfg.Unsafe_Choices (Cfg.Value (CR));
      begin
         for C in U.Unsafe_Choice loop
            if U.Contains (Choices, C) then
               Put_Line ("    - " & C'Image);
            end if;
         end loop;
      end;

      Sub.Submit_Message (Cfg.Value (CR), Msg, Ctx, Result);
      Print_Result (Result);
   end;
end Ex_Plaintext_Unsafe;
