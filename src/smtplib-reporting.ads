--  Smtplib.Reporting -- the diagnostic + progress emission channel that wires
--  the Phase-1 diagnostic value types and the redaction filter to the injected
--  caller sinks (section 41).
--
--  A Reporter is the one place where a diagnostic event or a progress update
--  crosses from the library into caller code. It enforces the two Phase-19
--  safety invariants:
--
--    DIAG-002  Privacy filtering runs BEFORE any sink invocation. Every
--              diagnostic event is passed through Diagnostics.Redact for the
--              configured privacy mode before Emit is dispatched, so a secret,
--              a message body, a full address, a subject, a filename, or a
--              path can never reach a sink under the default Metadata_Minimal
--              mode. Progress updates carry only counts and phases and are
--              privacy-safe by construction.
--
--    DIAG-001  Diagnostics and progress have NO protocol effect. A sink that
--              raises is caught here: the failing sink is DISABLED for the
--              remainder of the operation, a Diagnostic_Callback_Disabled
--              warning is recorded, and control returns normally. Emission
--              never alters command sequencing or a submission outcome.
--
--  A Reporter is a limited, single-owner value: it holds mutable disabled
--  flags and a bounded warning accumulator, so it is never copied. The
--  orchestration layers reach it by reference through the operation context.
with Smtplib.Diagnostics;
with Smtplib.Extensions;
with Smtplib.Results;

package Smtplib.Reporting is

   pragma Preelaborate;

   --  The emission channel. Limited (single owner): a submission builds one,
   --  threads a reference to it down the call chain, and harvests its warnings
   --  when the operation ends.
   type Reporter is limited private;

   --  Build a reporter over the injected sinks and privacy mode. Either sink
   --  may be null (that facility is simply not exercised). Under
   --  Metadata_Minimal (the default) every non-public diagnostic field is
   --  redacted before emission.
   --  @param Diagnostics The diagnostic sink, or null.
   --  @param Progress The progress sink, or null.
   --  @param Privacy The privacy mode governing redaction.
   --  @return A reporter ready to emit.
   function Make_Reporter
     (Diagnostics : access Extensions.Diagnostic_Sink'Class := null;
      Progress    : access Extensions.Progress_Sink'Class := null;
      Privacy     : Smtplib.Diagnostics.Privacy_Mode :=
        Smtplib.Diagnostics.Metadata_Minimal) return Reporter;

   --  Whether a diagnostic sink is attached and still enabled.
   --  @param R The reporter.
   --  @return True when a diagnostic Emit would reach a sink.
   function Diagnostics_Active (R : Reporter) return Boolean;

   --  Whether a progress sink is attached and still enabled.
   --  @param R The reporter.
   --  @return True when a progress Report would reach a sink.
   function Progress_Active (R : Reporter) return Boolean;

   --  Emit one diagnostic event. The event is redacted for the reporter's
   --  privacy mode (DIAG-002) and then dispatched to the sink inside an
   --  exception firewall (DIAG-001). A no-op when no sink is attached or the
   --  sink has been disabled by an earlier failure.
   --  @param R The reporter (its disabled flag and warnings may change).
   --  @param E The raw (un-redacted) diagnostic event.
   procedure Emit (R : in out Reporter; E : Smtplib.Diagnostics.Event);

   --  Report one progress update to the progress sink inside the same
   --  exception firewall (DIAG-001). Progress updates carry only counts and a
   --  phase, so no redaction is required. A no-op when no progress sink is
   --  attached or it has been disabled.
   --  @param R The reporter (its disabled flag and warnings may change).
   --  @param Update The non-sensitive progress snapshot.
   procedure Report
     (R : in out Reporter; Update : Extensions.Progress_Update);

   --  The warnings the reporter accumulated (a Diagnostic_Callback_Disabled
   --  entry for each sink that was disabled after raising). Callers merge these
   --  into their operation result so a diagnostics failure is visible.
   --  @param R The reporter.
   --  @return The accumulated warning list (possibly empty).
   function Warnings (R : Reporter) return Results.Warning_List;

private

   type Reporter is limited record
      Diag     : access Extensions.Diagnostic_Sink'Class := null;
      Prog     : access Extensions.Progress_Sink'Class := null;
      Privacy  : Smtplib.Diagnostics.Privacy_Mode :=
        Smtplib.Diagnostics.Metadata_Minimal;
      Diag_Off : Boolean := False;  --  the diagnostic sink raised and is off
      Prog_Off : Boolean := False;  --  the progress sink raised and is off
      Notes    : Results.Warning_List := Results.No_Warnings;
   end record;

   function Diagnostics_Active (R : Reporter) return Boolean is
     (R.Diag /= null and then not R.Diag_Off);

   function Progress_Active (R : Reporter) return Boolean is
     (R.Prog /= null and then not R.Prog_Off);

   function Warnings (R : Reporter) return Results.Warning_List is (R.Notes);

end Smtplib.Reporting;
