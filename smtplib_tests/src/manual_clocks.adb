--  Manual_Clocks -- bodies for the test clock and token doubles.

package body Manual_Clocks is

   use type Net.Monotonic_Instant;

   function Create return Manual_Clock is
   begin
      return (Clk.Monotonic_Clock with Current => Net.Epoch);
   end Create;

   procedure Advance (Clock : in out Manual_Clock; Span : Duration) is
   begin
      Clock.Current := Clock.Current + Span;
   end Advance;

   function Create_Token return Manual_Token is
   begin
      return (Clk.Cancellation_Token with Cancelled => False);
   end Create_Token;

   procedure Request_Cancel (Token : in out Manual_Token) is
   begin
      Token.Cancelled := True;
   end Request_Cancel;

   function Create_Real_Time return Real_Time_Clock is
   begin
      return (Clk.Monotonic_Clock with Start => Ada.Real_Time.Clock);
   end Create_Real_Time;

   overriding function Now
     (Clock : Real_Time_Clock) return Net.Monotonic_Instant
   is
      use type Ada.Real_Time.Time;
      Elapsed : constant Duration :=
        Ada.Real_Time.To_Duration (Ada.Real_Time.Clock - Clock.Start);
   begin
      return Net."+" (Net.Epoch, Elapsed);
   end Now;

end Manual_Clocks;
