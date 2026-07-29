--  Smtplib.Results.Common -- concrete result instantiations that prove the
--  named-result pattern.
--
--  These two instantiations demonstrate that Operation_Result yields a distinct
--  named result type per value type. Later layers add their own named results;
--  these exist so the pattern is exercised from the foundational layer.
package Smtplib.Results.Common is

   pragma Preelaborate;

   --  A result carrying a delivery-confidence classification.
   package Confidence_Results is
     new Operation_Result (Success_Value => Delivery_Confidence);

   --  A result carrying a size estimate.
   package Size_Results is
     new Operation_Result (Success_Value => Size_Estimate);

end Smtplib.Results.Common;
