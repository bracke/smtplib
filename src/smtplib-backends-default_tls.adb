--  Smtplib.Backends.Default_Tls -- implementation.
--
--  There is intentionally nothing here that touches a socket, a certificate, or
--  a cipher: this backend is the honest "no TLS available" seam. Every operation
--  either fails closed or reports "unsupported".

package body Smtplib.Backends.Default_Tls is

   function Make return Unavailable_Tls_Backend is
     (Unavailable_Tls_Backend'
        (Smtplib.Tls.Tls_Backend with null record));

   overriding procedure Establish
     (Backend   : in out Unavailable_Tls_Backend;
      Plaintext : Network.Connections.Connection_Reference;
      Settings  : Smtplib.Tls.Tls_Settings;
      Hostname  : String;
      Context   : Network.Connections.Operation_Context;
      Secured   : out Network.Connections.Connection_Reference;
      Metadata  : out Smtplib.Tls.Tls_Metadata;
      Status    : out Smtplib.Tls.Handshake_Status)
   is
      --  Every input is deliberately ignored: this backend performs no
      --  handshake, so it reads nothing from Settings/Hostname/Context and never
      --  touches Plaintext. Not writing to Plaintext is the point -- no octet is
      --  ever sent, so nothing can be mistaken for a real upgrade.
      pragma Unreferenced (Backend, Plaintext, Settings, Hostname, Context);
   begin
      Secured  := null;
      Metadata := Smtplib.Tls.No_Metadata;
      Status   := Smtplib.Tls.Handshake_No_Backend;
   end Establish;

   function No_Backend_Error return Errors.Error is
     (Smtplib.Tls.Tls_Error
        (Kind        => Errors.Unavailable,
         Message_Key => "smtplib.tls.no-backend-available",
         Context     =>
           "no concrete TLS backend is available in this build; supply a "
           & "TLS-provider backend"));

   function Capabilities
     (Backend : Unavailable_Tls_Backend) return Backend_Capabilities
   is
      pragma Unreferenced (Backend);
   begin
      --  Honest: this backend enforces no security property whatsoever.
      return No_Capabilities;
   end Capabilities;

end Smtplib.Backends.Default_Tls;
