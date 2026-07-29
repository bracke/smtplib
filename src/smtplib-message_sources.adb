package body Smtplib.Message_Sources is

   ---------------------------------------------------------------------------
   --  Source_Error
   ---------------------------------------------------------------------------

   function Source_Error (Key : String) return Smtplib.Errors.Error is
     (Smtplib.Errors.Make
        (Kind        => Smtplib.Errors.Internal_Error,
         Domain      => Smtplib.Errors.Content_Source_Domain,
         Phase       => Smtplib.Errors.Content_Transfer_Phase,
         Message_Key => Key));

end Smtplib.Message_Sources;
