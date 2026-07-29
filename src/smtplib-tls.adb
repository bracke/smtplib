--  Smtplib.Tls -- body.

package body Smtplib.Tls is

   function Make_Settings
     (Security        : Network.Connection_Security := Network.Starttls;
      Min_Version     : Tls_Version := Tls_1_2;
      Sni_Server_Name : String := "";
      Trust           : Trust_Source := System_Trust;
      Trust_Path      : String := "";
      Client_Cert     : String := "";
      Shutdown        : Shutdown_Policy := Bidirectional_Bounded)
      return Tls_Settings is
   begin
      return
        (Security     => Security,
         Min_Version  => Min_Version,
         Verify_Peer  => True,
         Verify_Host  => True,
         Sni          => Sni_Text.Of_String (Sni_Server_Name),
         Trust_Kind   => Trust,
         Path         => Path_Text.Of_String (Trust_Path),
         Cert         => Cert_Ref_Text.Of_String (Client_Cert),
         Shutdown_Pol => Shutdown,
         Unsafe_Set   => Smtplib.Unsafe.No_Unsafe_Choices);
   end Make_Settings;

   function Make_Metadata
     (Negotiated_Version : Tls_Version;
      Cipher             : String := "";
      Subject            : String := "";
      Issuer             : String := "";
      Valid_From         : String := "";
      Valid_To           : String := "";
      Fingerprint        : String := "";
      Verification       : Verification_Result := Verification_Succeeded;
      Resumed            : Boolean := False;
      Binding_Kind       : Channel_Binding_Kind := No_Channel_Binding;
      Binding_Data       : Octet_Array := [1 .. 0 => 0]) return Tls_Metadata
   is
      Len : constant Natural :=
        Natural'Min (Binding_Data'Length, Max_Channel_Binding);
      Result : Tls_Metadata;
   begin
      Result.Version   := Negotiated_Version;
      Result.Ciph      := Cipher_Text.Of_String (Cipher);
      Result.Subj      := Field_Text.Of_String (Subject);
      Result.Iss       := Field_Text.Of_String (Issuer);
      Result.From_Text := Field_Text.Of_String (Valid_From);
      Result.To_Text   := Field_Text.Of_String (Valid_To);
      Result.Fp        := Fp_Text.Of_String (Fingerprint);
      Result.Verify    := Verification;
      Result.Resumed   := Resumed;
      Result.Bind_Kind := Binding_Kind;
      Result.Bind_Len  := Len;
      for I in 0 .. Len - 1 loop
         Result.Bind (Result.Bind'First + I) :=
           Binding_Data (Binding_Data'First + I);
      end loop;
      return Result;
   end Make_Metadata;

   function Tls_Error
     (Kind        : Errors.Error_Kind;
      Message_Key : String;
      Context     : String := "") return Errors.Error is
   begin
      return Errors.Make
        (Kind        => Kind,
         Domain      => Errors.Tls_Domain,
         Phase       => Errors.Tls_Phase,
         Message_Key => Message_Key,
         Context     => Context);
   end Tls_Error;

end Smtplib.Tls;
