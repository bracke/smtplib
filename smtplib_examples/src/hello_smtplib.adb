with Ada.Text_IO;

with Smtplib;

--  Hello Smtplib -- the Phase 0 placeholder example. It proves the example
--  crate links the library by printing its version. The 20 real, end-to-end
--  examples arrive in Phase 19.
procedure Hello_Smtplib is
begin
   Ada.Text_IO.Put_Line ("smtplib version " & Smtplib.Library_Version);
end Hello_Smtplib;
