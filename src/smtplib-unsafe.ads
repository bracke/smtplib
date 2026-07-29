--  Smtplib.Unsafe -- the traceable vocabulary of deliberately unsafe choices
--  (section 45).
--
--  The library exposes no broad "unsafe mode". Instead, each specific unsafe
--  capability is an explicit, named choice the caller must opt into, and every
--  such choice is carried through the result layers so its use stays traceable.
--  The concrete unsafe constructors -- TLS without verification, permission to
--  use plaintext authentication, declaring a raw message trusted,
--  acknowledging duplicate-delivery risk on a retry, and supplying an opaque
--  pre-validated header field -- are introduced by later phases and will live
--  here.
--
--  For the foundational layer this package defines only the shared vocabulary:
--  the enumeration of unsafe choices and a set type that later configurations
--  and results attach so that any unsafe usage is visible end to end. No unsafe
--  operation exists yet.
package Smtplib.Unsafe is

   pragma Pure;

   --  A specific, deliberately unsafe capability the caller may opt into
   --  (section 45). Each corresponds to an unsafe constructor added in a later
   --  phase.
   type Unsafe_Choice is
     (Tls_Without_Verification,
      --  Establish TLS without verifying the peer certificate or hostname.
      Plaintext_Authentication_Permitted,
      --  Permit an authentication mechanism that sends a reusable secret in
      --  the clear.
      Trusted_Raw_Message,
      --  Treat a caller-supplied raw serialized message as already valid.
      Duplicate_Risk_Retry_Acknowledged,
      --  Acknowledge that retrying after an unknown outcome risks duplicate
      --  delivery.
      Opaque_Prevalidated_Header_Field);
      --  Insert a single opaque header field the caller asserts is valid.

   --  The set of unsafe choices in effect. Later configurations and results
   --  carry a value of this type so unsafe usage is traceable through every
   --  layer.
   type Unsafe_Choice_Set is array (Unsafe_Choice) of Boolean;

   --  No unsafe choice enabled: the secure default.
   No_Unsafe_Choices : constant Unsafe_Choice_Set := [others => False];

end Smtplib.Unsafe;
