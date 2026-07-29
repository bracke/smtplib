--  Smtplib.Protocol -- body: the shared decimal formatter.

package body Smtplib.Protocol is

   function Decimal (Value : Smtplib.Octet_Count) return String is
      --  Octet_Count tops out below 10**19, so twenty digits always suffice.
      Buf : String (1 .. 20);
      Pos : Natural := Buf'Last;
      N   : Smtplib.Octet_Count := Value;
   begin
      if N = 0 then
         return "0";
      end if;
      while N > 0 loop
         Buf (Pos) :=
           Character'Val (Character'Pos ('0') + Integer (N mod 10));
         Pos := Pos - 1;
         N := N / 10;
      end loop;
      return Buf (Pos + 1 .. Buf'Last);
   end Decimal;

end Smtplib.Protocol;
