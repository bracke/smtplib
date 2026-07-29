--  Smtplib.Tls.Unsafe -- body.

package body Smtplib.Tls.Unsafe is

   function Settings_Without_Verification
     (Security        : Network.Connection_Security := Network.Starttls;
      Min_Version     : Tls_Version := Tls_1_2;
      Sni_Server_Name : String := "";
      Trust           : Trust_Source := System_Trust;
      Trust_Path      : String := "";
      Client_Cert     : String := "";
      Shutdown        : Shutdown_Policy := Bidirectional_Bounded)
      return Tls_Settings
   is
      Choices : Smtplib.Unsafe.Unsafe_Choice_Set :=
        Smtplib.Unsafe.No_Unsafe_Choices;
   begin
      Choices (Smtplib.Unsafe.Tls_Without_Verification) := True;
      return
        (Security     => Security,
         Min_Version  => Min_Version,
         Verify_Peer  => False,
         Verify_Host  => False,
         Sni          => Sni_Text.Of_String (Sni_Server_Name),
         Trust_Kind   => Trust,
         Path         => Path_Text.Of_String (Trust_Path),
         Cert         => Cert_Ref_Text.Of_String (Client_Cert),
         Shutdown_Pol => Shutdown,
         Unsafe_Set   => Choices);
   end Settings_Without_Verification;

end Smtplib.Tls.Unsafe;
