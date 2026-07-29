package body Smtplib.Results is

   ------------------
   -- Make_Warning --
   ------------------

   function Make_Warning
     (Kind   : Warning_Kind;
      Detail : String := "") return Warning
   is
   begin
      return (Kind => Kind, Detail => Details.Clamp (Detail));
   end Make_Warning;

   ----------
   -- Kind --
   ----------

   function Kind (Item : Warning) return Warning_Kind is
     (Item.Kind);

   ------------
   -- Detail --
   ------------

   function Detail (Item : Warning) return String is
     (Details.To_String (Item.Detail));

   ------------
   -- Length --
   ------------

   function Length (List : Warning_List) return Warning_Count is
     (List.Count);

   -------------
   -- Is_Full --
   -------------

   function Is_Full (List : Warning_List) return Boolean is
     (List.Count = Max_Warnings);

   ------------
   -- Append --
   ------------

   function Append (List : Warning_List; Item : Warning) return Warning_List is
      Result : Warning_List := List;
   begin
      if Result.Count < Max_Warnings then
         Result.Count := Result.Count + 1;
         Result.Items (Result.Count) := Item;
      end if;
      return Result;
   end Append;

   -------------
   -- Element --
   -------------

   function Element (List : Warning_List; Index : Positive) return Warning is
     (List.Items (Index));

   ----------------------
   -- Operation_Result --
   ----------------------

   package body Operation_Result is

      -------------
      -- Success --
      -------------

      function Success
        (Value    : Success_Value;
         Warnings : Warning_List := No_Warnings) return Result
      is
      begin
         return (Ok => True, Notes => Warnings, The_Value => Value);
      end Success;

      -------------
      -- Failure --
      -------------

      function Failure
        (Error    : Errors.Error;
         Warnings : Warning_List := No_Warnings) return Result
      is
      begin
         return (Ok => False, Notes => Warnings, The_Error => Error);
      end Failure;

      ----------------
      -- Is_Success --
      ----------------

      function Is_Success (R : Result) return Boolean is
        (R.Ok);

      ----------------
      -- Is_Failure --
      ----------------

      function Is_Failure (R : Result) return Boolean is
        (not R.Ok);

      -----------
      -- Value --
      -----------

      function Value (R : Result) return Success_Value is
        (R.The_Value);

      -----------
      -- Error --
      -----------

      function Error (R : Result) return Errors.Error is
        (R.The_Error);

      --------------
      -- Warnings --
      --------------

      function Warnings (R : Result) return Warning_List is
        (R.Notes);

   end Operation_Result;

end Smtplib.Results;
