--  Smtplib.Reporting -- implementation of the diagnostic + progress channel.
package body Smtplib.Reporting is

   package Diag renames Smtplib.Diagnostics;

   ---------------------------------------------------------------------------
   --  Make_Reporter
   ---------------------------------------------------------------------------

   function Make_Reporter
     (Diagnostics : access Extensions.Diagnostic_Sink'Class := null;
      Progress    : access Extensions.Progress_Sink'Class := null;
      Privacy     : Diag.Privacy_Mode := Diag.Metadata_Minimal) return Reporter is
   begin
      return R : Reporter do
         R.Diag    := Diagnostics;
         R.Prog    := Progress;
         R.Privacy := Privacy;
      end return;
   end Make_Reporter;

   ---------------------------------------------------------------------------
   --  Disable helper -- record the one-time Diagnostic_Callback_Disabled note.
   ---------------------------------------------------------------------------

   procedure Note_Disabled (R : in out Reporter; Detail : String) is
   begin
      R.Notes :=
        Results.Append
          (R.Notes,
           Results.Make_Warning (Results.Diagnostic_Callback_Disabled, Detail));
   end Note_Disabled;

   ---------------------------------------------------------------------------
   --  Emit -- redact (DIAG-002) then dispatch behind a firewall (DIAG-001).
   ---------------------------------------------------------------------------

   procedure Emit (R : in out Reporter; E : Diag.Event) is
   begin
      if R.Diag = null or else R.Diag_Off then
         return;
      end if;

      --  DIAG-002: privacy filtering happens BEFORE the sink is invoked.
      declare
         Redacted : constant Diag.Event := Diag.Redact (E, R.Privacy);
      begin
         --  DIAG-001: a raised sink is caught; the sink is disabled, a warning
         --  is recorded, and processing continues unaffected.
         R.Diag.Emit (Redacted);
      exception
         when others =>
            R.Diag_Off := True;
            Note_Disabled (R, "diagnostic sink raised; disabled for operation");
      end;
   end Emit;

   ---------------------------------------------------------------------------
   --  Report -- progress behind the same firewall (DIAG-001).
   ---------------------------------------------------------------------------

   procedure Report
     (R : in out Reporter; Update : Extensions.Progress_Update) is
   begin
      if R.Prog = null or else R.Prog_Off then
         return;
      end if;

      R.Prog.Report (Update);
   exception
      when others =>
         R.Prog_Off := True;
         Note_Disabled (R, "progress sink raised; disabled for operation");
   end Report;

end Smtplib.Reporting;
