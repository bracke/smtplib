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

end Manual_Clocks;
