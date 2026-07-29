--  Smtplib.Backends.Default_Random -- the concrete random backend over the
--  operating-system CSPRNG (sections 43, 44).
--
--  This is the first concrete backend in the library: an implementation of the
--  Phase-1 Smtplib.Extensions.Random_Source seam that draws unpredictable octets
--  from the operating system's cryptographically secure random source through
--  cryptolib (CryptoLib.OS_Random). It has no state of its own -- the OS source
--  is stateless -- so it introduces no global mutable state and needs no
--  initialization.
--
--  Backend honesty (section 43): if the OS entropy source cannot deliver, Fill
--  does NOT fabricate zero "random" octets and pass them off as secure. It
--  raises CSPRNG_Unavailable rather than pretending. The capability query
--  reports secure random available.
with Smtplib.Extensions;

package Smtplib.Backends.Default_Random is

   --  Raised when the operating-system CSPRNG fails to deliver octets. A caller
   --  that must proceed without OS entropy has to choose a different source; the
   --  backend never silently returns weak bytes.
   CSPRNG_Unavailable : exception;

   --  The OS-backed random source. Limited (a backend has identity and is never
   --  copied) and stateless.
   type Os_Random_Source is
     limited new Smtplib.Extensions.Random_Source with null record;

   --  A fresh OS random source.
   --  @return The stateless source.
   function Make return Os_Random_Source;

   --  Fill Buffer entirely with unpredictable octets from the OS CSPRNG. Raises
   --  CSPRNG_Unavailable if the OS source fails (never returns weak bytes).
   --  @param Source The random source.
   --  @param Buffer The buffer to fill; every element is written.
   overriding procedure Fill
     (Source : in out Os_Random_Source; Buffer : out Octet_Array);

   --  This backend's declared capabilities: secure random is available; the
   --  transport and TLS properties are not this backend's concern (they belong
   --  to the network and TLS backends).
   --  @param Source The random source.
   --  @return A capability declaration with Secure_Random set.
   function Capabilities
     (Source : Os_Random_Source) return Backend_Capabilities;

end Smtplib.Backends.Default_Random;
