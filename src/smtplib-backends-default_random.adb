--  Smtplib.Backends.Default_Random -- implementation.
with Ada.Streams;
with CryptoLib.OS_Random;

package body Smtplib.Backends.Default_Random is

   function Make return Os_Random_Source is
     (Os_Random_Source'(Smtplib.Extensions.Random_Source with null record));

   overriding procedure Fill
     (Source : in out Os_Random_Source; Buffer : out Octet_Array)
   is
      pragma Unreferenced (Source);
      use Ada.Streams;
      Tmp     : Stream_Element_Array (1 .. Stream_Element_Offset (Buffer'Length));
      Success : Boolean;
   begin
      if Buffer'Length = 0 then
         return;
      end if;

      CryptoLib.OS_Random.Fill_OS (Tmp, Success);

      if not Success then
         --  The OS CSPRNG failed. cryptolib has zeroed Tmp; we refuse to pass
         --  those zero octets off as random (section 43, backend honesty).
         raise CSPRNG_Unavailable
           with "operating-system secure random source unavailable";
      end if;

      for I in Buffer'Range loop
         Buffer (I) :=
           Octet (Tmp (Stream_Element_Offset (I - Buffer'First) + 1));
      end loop;
   end Fill;

   function Capabilities
     (Source : Os_Random_Source) return Backend_Capabilities
   is
      pragma Unreferenced (Source);
   begin
      return (Secure_Random => True, others => False);
   end Capabilities;

end Smtplib.Backends.Default_Random;
