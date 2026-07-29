--  Smtplib.Network.Clocks -- bodies for the derived helpers.

package body Smtplib.Network.Clocks is

   function Deadline_After
     (Clock : Monotonic_Clock'Class; Span : Duration) return Deadline is
     (Deadline_At (Now (Clock) + Span));

   function Make_Context
     (Clock   : access constant Monotonic_Clock'Class := null;
      Cancel  : access constant Cancellation_Token'Class := null;
      Timeout : Deadline := No_Deadline;
      Limits  : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults) return Operation_Context is
     (Clock => Clock, Cancel => Cancel, Timeout => Timeout, Limits => Limits);

   function Cancel_Requested (Context : Operation_Context) return Boolean is
   begin
      return Context.Cancel /= null and then Is_Cancelled (Context.Cancel.all);
   end Cancel_Requested;

   function Deadline_Reached (Context : Operation_Context) return Boolean is
   begin
      return Context.Clock /= null
        and then Is_Expired (Context.Timeout, Now (Context.Clock.all));
   end Deadline_Reached;

end Smtplib.Network.Clocks;
