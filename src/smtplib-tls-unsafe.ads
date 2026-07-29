--  Smtplib.Tls.Unsafe -- the traceable escape hatch that disables TLS
--  verification (section 45, invariant TLS-001).
--
--  The safe constructor Smtplib.Tls.Make_Settings never yields settings with
--  verification off. This child is the ONLY way to obtain such settings, and it
--  is deliberately awkward to reach: a caller must name this package and call a
--  constructor whose very name says what it gives up. The resulting settings
--  carry the Tls_Without_Verification unsafe choice, so the decision is visible
--  in the configuration and can be propagated through the result layers -- no
--  code path can turn verification off without leaving that trace.
with Smtplib.Network;

package Smtplib.Tls.Unsafe is

   pragma Preelaborate;

   --  Build TLS settings with peer and hostname verification DISABLED. This
   --  removes the protection against an active man-in-the-middle attacker and
   --  must be used only in a controlled test or captive environment. The
   --  returned settings record the Tls_Without_Verification unsafe choice, so
   --  every layer that carries the settings can see the risk was accepted.
   --  @param Security The transport mode (Starttls or Implicit_Tls).
   --  @param Min_Version The lowest acceptable negotiated version.
   --  @param Sni_Server_Name The SNI name to present; empty derives from host.
   --  @param Trust Where trust anchors come from (irrelevant while verification
   --     is off, but preserved for completeness).
   --  @param Trust_Path The path for Custom_File / Custom_Dir.
   --  @param Client_Cert An opaque client certificate reference, or empty.
   --  @param Shutdown The bounded shutdown policy.
   --  @return Settings with verification off and the unsafe choice recorded.
   function Settings_Without_Verification
     (Security        : Network.Connection_Security := Network.Starttls;
      Min_Version     : Tls_Version := Tls_1_2;
      Sni_Server_Name : String := "";
      Trust           : Trust_Source := System_Trust;
      Trust_Path      : String := "";
      Client_Cert     : String := "";
      Shutdown        : Shutdown_Policy := Bidirectional_Bounded)
      return Tls_Settings
     with Pre =>
       Security in Network.Starttls | Network.Implicit_Tls
       and then Sni_Server_Name'Length <= Max_Sni_Length
       and then Trust_Path'Length <= Max_Trust_Path_Length
       and then Client_Cert'Length <= Max_Client_Cert_Length
       and then (if Trust in Custom_File | Custom_Dir
                 then Trust_Path'Length > 0 else Trust_Path'Length = 0),
       Post =>
         not Verifies_Peer (Settings_Without_Verification'Result)
         and then not Verifies_Hostname
                        (Settings_Without_Verification'Result)
         and then Unsafe_Choices (Settings_Without_Verification'Result)
                    (Smtplib.Unsafe.Tls_Without_Verification);

end Smtplib.Tls.Unsafe;
