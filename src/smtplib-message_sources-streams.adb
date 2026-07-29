package body Smtplib.Message_Sources.Streams is

   use type Ada.Streams.Stream_Element_Offset;

   overriding function Capabilities
     (Src : Stream_Source) return Source_Capabilities
   is
      pragma Unreferenced (Src);
   begin
      return (Repeatability => Single_Use,
              Size          => Unknown_Size,
              Seekable      => False,
              Stability     => Volatile);
   end Capabilities;

   overriding procedure Open
     (Src     : in out Stream_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome)
   is
      pragma Unreferenced (Context);
   begin
      if Src.Ever_Opened then
         Result := Already_Consumed;   --  Single_Use
         return;
      end if;
      Src.Ever_Opened := True;
      Src.Opened      := True;
      Src.Ended       := False;
      Src.Failed      := False;
      Result          := Opened;
   end Open;

   overriding procedure Read
     (Src    : in out Stream_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome)
   is
      Buffer : Ada.Streams.Stream_Element_Array
                 (1 .. Ada.Streams.Stream_Element_Offset (Into'Length));
      SE_Last : Ada.Streams.Stream_Element_Offset;
   begin
      Into := [others => 0];

      if Src.Ended then
         Last   := Into'First - 1;
         Status := End_Of_Data;
         return;
      end if;

      begin
         Ada.Streams.Read (Src.Stream.all, Buffer, SE_Last);
      exception
         when others =>
            Src.Failed := True;
            Src.Ended  := True;
            Last       := Into'First - 1;
            Status     := Read_Failed;
            return;
      end;

      if SE_Last < Buffer'First then
         --  Zero elements returned means the stream is exhausted.
         Src.Ended := True;
         Last      := Into'First - 1;
         Status    := End_Of_Data;
         return;
      end if;

      for I in Buffer'First .. SE_Last loop
         Into (Into'First + Natural (I - Buffer'First)) :=
           Octet (Buffer (I));
      end loop;
      Last   := Into'First + Natural (SE_Last - Buffer'First);
      Status := Data_Available;
   end Read;

   overriding procedure Close (Src : in out Stream_Source) is
   begin
      Src.Opened := False;
   end Close;

   overriding function Last_Error
     (Src : Stream_Source) return Smtplib.Errors.Error
   is
   begin
      if Src.Failed then
         return Smtplib.Errors.Make
           (Kind        => Smtplib.Errors.Internal_Error,
            Domain      => Smtplib.Errors.Content_Source_Domain,
            Phase       => Smtplib.Errors.Content_Transfer_Phase,
            Message_Key => "smtplib.content-source.stream-read-failed");
      else
         return Source_Error ("smtplib.content-source.no-error");
      end if;
   end Last_Error;

end Smtplib.Message_Sources.Streams;
