--  Tls_Doubles -- body.

package body Tls_Doubles is

   procedure Configure
     (B        : in out Scripted_Tls_Backend;
      Secured  : Conns.Connection_Reference;
      Script   : Handshake_Script := Succeed;
      Metadata : Tls.Tls_Metadata := Tls.No_Metadata) is
   begin
      B.Secured := Secured;
      B.Script  := Script;
      B.Meta    := Metadata;
      B.Invoked := False;
   end Configure;

   function As_Reference
     (C : access SS.Scripted_Connection) return Conns.Connection_Reference
   is
      --  The scripted connections are stack-local in the tests but always
      --  outlive the references handed out here; suppress the dynamic
      --  accessibility check the conversion to a library-level access type
      --  would otherwise raise.
      pragma Suppress (Accessibility_Check);
   begin
      return Conns.Connection_Reference (C);
   end As_Reference;

   overriding procedure Establish
     (Backend   : in out Scripted_Tls_Backend;
      Plaintext : Conns.Connection_Reference;
      Settings  : Tls.Tls_Settings;
      Hostname  : String;
      Context   : Conns.Operation_Context;
      Secured   : out Conns.Connection_Reference;
      Metadata  : out Tls.Tls_Metadata;
      Status    : out Tls.Handshake_Status)
   is
      pragma Unreferenced (Plaintext, Settings, Hostname, Context);
   begin
      Backend.Invoked := True;
      Metadata := Backend.Meta;
      case Backend.Script is
         when Succeed =>
            Secured := Backend.Secured;
            Status  := Tls.Handshake_Ok;
         when Fail_Verification =>
            Secured := null;
            Status  := Tls.Handshake_Verification_Failed;
         when Fail_Unsupported =>
            Secured := null;
            Status  := Tls.Handshake_Unsupported;
         when Fail_Generic =>
            Secured := null;
            Status  := Tls.Handshake_Failed;
      end case;
   end Establish;

end Tls_Doubles;
