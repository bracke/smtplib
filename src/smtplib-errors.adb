package body Smtplib.Errors is

   ----------
   -- Make --
   ----------

   function Make
     (Kind        : Error_Kind;
      Domain      : Error_Domain;
      Phase       : Operation_Phase;
      Message_Key : String;
      Transient   : Boolean := False;
      Retryable   : Boolean := False;
      Context     : String := "") return Error
   is
      E : Error;
   begin
      E.Core.Kind := Kind;
      E.Core.Domain := Domain;
      E.Core.Phase := Phase;
      E.Core.Key := Keys.Clamp (Message_Key);
      E.Core.Transient := Transient;
      E.Core.Retryable := Retryable;
      if Context /= "" then
         E.Core.Context_Set := True;
         E.Core.Context := Contexts.Clamp (Context);
      end if;
      return E;
   end Make;

   -------------------
   -- With_Argument --
   -------------------

   function With_Argument
     (Source : Error;
      Name   : String;
      Value  : String) return Error
   is
      Result : Error := Source;
   begin
      if Result.Core.Arg_Count < Max_Arguments then
         Result.Core.Arg_Count := Result.Core.Arg_Count + 1;
         Result.Core.Args (Result.Core.Arg_Count) :=
           (Name  => Names.Clamp (Name),
            Value => Values.Clamp (Value));
      end if;
      return Result;
   end With_Argument;

   ---------------
   -- Caused_By --
   ---------------

   function Caused_By (Outer : Error; Cause : Error) return Error is
      Result : Error := Outer;

      procedure Push (Item : Error_Core) is
      begin
         if Result.Cause_Total < Max_Cause_Depth then
            Result.Cause_Total := Result.Cause_Total + 1;
            Result.Causes (Result.Cause_Total) := Item;
         end if;
      end Push;

   begin
      Push (Cause.Core);
      for I in 1 .. Cause.Cause_Total loop
         Push (Cause.Causes (I));
      end loop;
      return Result;
   end Caused_By;

   ----------
   -- Kind --
   ----------

   function Kind (E : Error) return Error_Kind is
     (E.Core.Kind);

   ------------
   -- Domain --
   ------------

   function Domain (E : Error) return Error_Domain is
     (E.Core.Domain);

   -----------
   -- Phase --
   -----------

   function Phase (E : Error) return Operation_Phase is
     (E.Core.Phase);

   -----------------
   -- Message_Key --
   -----------------

   function Message_Key (E : Error) return String is
     (Keys.To_String (E.Core.Key));

   ------------------
   -- Is_Transient --
   ------------------

   function Is_Transient (E : Error) return Boolean is
     (E.Core.Transient);

   ------------------
   -- Is_Retryable --
   ------------------

   function Is_Retryable (E : Error) return Boolean is
     (E.Core.Retryable);

   -----------------
   -- Has_Context --
   -----------------

   function Has_Context (E : Error) return Boolean is
     (E.Core.Context_Set);

   -------------
   -- Context --
   -------------

   function Context (E : Error) return String is
     (Contexts.To_String (E.Core.Context));

   --------------------
   -- Argument_Count --
   --------------------

   function Argument_Count (E : Error) return Argument_Range is
     (E.Core.Arg_Count);

   -------------------
   -- Argument_Name --
   -------------------

   function Argument_Name (E : Error; Index : Argument_Index) return String is
     (Names.To_String (E.Core.Args (Index).Name));

   --------------------
   -- Argument_Value --
   --------------------

   function Argument_Value (E : Error; Index : Argument_Index) return String is
     (Values.To_String (E.Core.Args (Index).Value));

   -----------------
   -- Cause_Depth --
   -----------------

   function Cause_Depth (E : Error) return Cause_Range is
     (E.Cause_Total);

   -----------
   -- Cause --
   -----------

   function Cause (E : Error; Index : Cause_Index) return Error is
     (Core        => E.Causes (Index),
      Cause_Total => 0,
      Causes      => [others => <>]);

end Smtplib.Errors;
