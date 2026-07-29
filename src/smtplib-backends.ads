--  Smtplib.Backends -- the runtime backend namespace and backend-capability
--  declaration (section 43).
--
--  A concrete backend (network, TLS, or random) declares, honestly, which
--  security- and transport-relevant properties it can actually enforce. The
--  configuration layer checks a requested security posture against this
--  declaration and FAILS rather than pretending an unsupported property is
--  enforced (section 43, backend honesty). The concrete network and TLS backends
--  land in later phases; the first concrete backend, the OS random source, lives
--  in the child Smtplib.Backends.Default_Random.
--
--  This root carries only the immutable capability value type; it holds no
--  state and pulls in no concrete backend.
package Smtplib.Backends is

   pragma Pure;

   --  The properties a runtime backend bundle can enforce (section 43). A field
   --  is True only when a concrete backend actually provides it; the secure
   --  default is False everywhere (No_Capabilities), so an unset field never
   --  reads as "supported".
   type Backend_Capabilities is record
      IPv4                     : Boolean := False;
      IPv6                     : Boolean := False;
      Interruptible_Resolution : Boolean := False;
      Interruptible_Connect    : Boolean := False;
      Interruptible_Read_Write : Boolean := False;
      Tls_1_2                  : Boolean := False;
      Tls_1_3                  : Boolean := False;
      System_Trust             : Boolean := False;
      Custom_Trust             : Boolean := False;
      Client_Certificates      : Boolean := False;
      Channel_Binding          : Boolean := False;
      Revocation_Checks        : Boolean := False;
      Secure_Random            : Boolean := False;
      Secure_Temporary_Files   : Boolean := False;
   end record;

   --  A declaration that enforces nothing: the secure default before any
   --  concrete backend is attached.
   No_Capabilities : constant Backend_Capabilities := (others => False);

   --  A declaration that a fully-featured backend bundle enforces everything.
   --  Used by tests and by a caller wiring a complete concrete runtime.
   Full_Capabilities : constant Backend_Capabilities := (others => True);

end Smtplib.Backends;
