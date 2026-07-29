with AUnit.Run;
with AUnit.Reporter.Text;
with All_Suites;

procedure Tests is
   procedure Run is new AUnit.Run.Test_Runner (All_Suites.Suite);
   Reporter : AUnit.Reporter.Text.Text_Reporter;
begin
   Run (Reporter);
end Tests;
