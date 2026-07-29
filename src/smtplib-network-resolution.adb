--  Smtplib.Network.Resolution -- body for the bounded append.

package body Smtplib.Network.Resolution is

   function Append
     (List : Resolved_Addresses; Item : Socket_Address) return Resolved_Addresses
   is
   begin
      if List.Count = Max_Resolved_Addresses then
         return List;
      end if;
      return Result : Resolved_Addresses := List do
         Result.Count := List.Count + 1;
         Result.Items (Result.Count) := Item;
      end return;
   end Append;

end Smtplib.Network.Resolution;
