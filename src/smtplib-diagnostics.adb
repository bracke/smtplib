package body Smtplib.Diagnostics is

   --  Whether a field of the given sensitivity is redacted under Mode.
   function Is_Redacted
     (Mode        : Privacy_Mode;
      Sensitivity : Field_Sensitivity) return Boolean
   is
     (case Mode is
         when Metadata_Minimal    => Sensitivity /= Public_Field,
         when Redacted_Addresses  =>
            Sensitivity in Address_Field | Path_Field | Secret_Field,
         when Full_Except_Secrets => Sensitivity = Secret_Field);

   ----------------
   -- Make_Event --
   ----------------

   function Make_Event
     (Kind  : Event_Kind;
      Phase : Errors.Operation_Phase) return Event
   is
      E : Event;
   begin
      E.Kind := Kind;
      E.Phase := Phase;
      return E;
   end Make_Event;

   ----------------
   -- With_Field --
   ----------------

   function With_Field
     (Source      : Event;
      Name        : String;
      Value       : String;
      Sensitivity : Field_Sensitivity := Public_Field) return Event
   is
      Result : Event := Source;
   begin
      if Result.Field_Total < Max_Fields then
         Result.Field_Total := Result.Field_Total + 1;
         Result.Fields (Result.Field_Total) :=
           (Name        => Field_Names.Clamp (Name),
            Value       => Field_Values.Clamp (Value),
            Sensitivity => Sensitivity);
      end if;
      return Result;
   end With_Field;

   ----------
   -- Kind --
   ----------

   function Kind (E : Event) return Event_Kind is
     (E.Kind);

   -----------
   -- Phase --
   -----------

   function Phase (E : Event) return Errors.Operation_Phase is
     (E.Phase);

   -----------------
   -- Field_Count --
   -----------------

   function Field_Count (E : Event) return Field_Range is
     (E.Field_Total);

   ----------------
   -- Field_Name --
   ----------------

   function Field_Name (E : Event; Index : Field_Index) return String is
     (Field_Names.To_String (E.Fields (Index).Name));

   -----------------
   -- Field_Value --
   -----------------

   function Field_Value (E : Event; Index : Field_Index) return String is
     (Field_Values.To_String (E.Fields (Index).Value));

   --------------------------
   -- Field_Sensitivity_Of --
   --------------------------

   function Field_Sensitivity_Of (E : Event; Index : Field_Index)
     return Field_Sensitivity is
     (E.Fields (Index).Sensitivity);

   ------------
   -- Redact --
   ------------

   function Redact (E : Event; Mode : Privacy_Mode) return Event is
      Result : Event := E;
   begin
      for I in 1 .. Result.Field_Total loop
         if Is_Redacted (Mode, Result.Fields (I).Sensitivity) then
            Result.Fields (I).Value := Field_Values.Clamp (Redaction_Marker);
         end if;
      end loop;
      return Result;
   end Redact;

end Smtplib.Diagnostics;
