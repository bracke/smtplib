package body Smtplib.Message_Sources.Callbacks is

   overriding function Capabilities
     (Src : Callback_Source) return Source_Capabilities
   is
      pragma Unreferenced (Src);
   begin
      return (Repeatability => Single_Use,
              Size          => Unknown_Size,
              Seekable      => False,
              Stability     => Volatile);
   end Capabilities;

   overriding procedure Open
     (Src     : in out Callback_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome)
   is
      pragma Unreferenced (Context);
   begin
      if Src.Ever_Opened then
         Result := Already_Consumed;   --  Single_Use: at most one open
         return;
      end if;
      Src.Ever_Opened := True;
      Src.Opened      := True;
      Src.Finished    := False;
      Src.Failure     := No_Failure;
      Result          := Opened;
   end Open;

   overriding procedure Read
     (Src    : in out Callback_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome)
   is
      Fill_Last     : Natural := Into'First - 1;
      Fill_Finished : Boolean := False;
   begin
      Into := [others => 0];

      if Src.Finished then
         Last   := Into'First - 1;
         Status := End_Of_Data;
         return;
      end if;

      --  Translate any provider exception into a structured failure at this
      --  adapter boundary; it never escapes the source.
      begin
         Src.Provider.Fill (Into, Fill_Last, Fill_Finished);
      exception
         when others =>
            Src.Failure  := Provider_Raised;
            Src.Finished := True;
            Last         := Into'First - 1;
            Status       := Read_Failed;
            return;
      end;

      if Fill_Finished then
         Src.Finished := True;
      end if;

      if Fill_Last < Into'First then
         --  No octets this fill.
         if Fill_Finished then
            Last   := Into'First - 1;
            Status := End_Of_Data;
         else
            --  Progress violation: refuse rather than loop forever (SRC-002).
            Src.Failure  := No_Progress;
            Src.Finished := True;
            Last         := Into'First - 1;
            Status       := Read_Failed;
         end if;
         return;
      end if;

      Last   := Fill_Last;
      Status := Data_Available;
   end Read;

   overriding procedure Close (Src : in out Callback_Source) is
   begin
      Src.Opened := False;
   end Close;

   overriding function Last_Error
     (Src : Callback_Source) return Smtplib.Errors.Error
   is
   begin
      case Src.Failure is
         when Provider_Raised =>
            return Smtplib.Errors.Make
              (Kind        => Smtplib.Errors.Internal_Error,
               Domain      => Smtplib.Errors.Callback_Domain,
               Phase       => Smtplib.Errors.Content_Transfer_Phase,
               Message_Key => "smtplib.content-source.provider-raised");
         when No_Progress =>
            return Smtplib.Errors.Make
              (Kind        => Smtplib.Errors.Internal_Error,
               Domain      => Smtplib.Errors.Callback_Domain,
               Phase       => Smtplib.Errors.Content_Transfer_Phase,
               Message_Key => "smtplib.content-source.provider-no-progress");
         when No_Failure =>
            return Source_Error ("smtplib.content-source.no-error");
      end case;
   end Last_Error;

end Smtplib.Message_Sources.Callbacks;
