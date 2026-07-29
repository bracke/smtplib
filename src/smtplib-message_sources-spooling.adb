package body Smtplib.Message_Sources.Spooling is

   overriding function Capabilities
     (Src : Spool_Source) return Source_Capabilities
   is (Repeatability => Random_Access,
       Size          => Exact_Size (Src.Handle.Spooled_Size),
       Seekable      => True,
       Stability     => Stable);

   overriding procedure Open
     (Src     : in out Spool_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome)
   is
      pragma Unreferenced (Context);
      Ok : Boolean;
   begin
      Src.Handle.Rewind (Ok);
      if not Ok then
         Src.Failed := True;
         Result     := Open_Failed;
         return;
      end if;
      Src.Opened := True;
      Src.Ended  := False;
      Src.Failed := False;
      Result     := Opened;
   end Open;

   overriding procedure Read
     (Src    : in out Spool_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome)
   is
      Fetch_Last  : Natural := Into'First - 1;
      Fetch_Ended : Boolean := False;
      Ok          : Boolean := False;
   begin
      Into := [others => 0];

      if not Src.Opened or else Src.Ended then
         Last   := Into'First - 1;
         Status := End_Of_Data;
         return;
      end if;

      Src.Handle.Fetch (Into, Fetch_Last, Fetch_Ended, Ok);

      if not Ok then
         Src.Failed := True;
         Src.Ended  := True;
         Last       := Into'First - 1;
         Status     := Read_Failed;
         return;
      end if;

      if Fetch_Ended then
         Src.Ended := True;
      end if;

      if Fetch_Last < Into'First then
         if Fetch_Ended then
            Last   := Into'First - 1;
            Status := End_Of_Data;
         else
            --  No progress and not ended: fail rather than loop (SRC-002).
            Src.Failed := True;
            Src.Ended  := True;
            Last       := Into'First - 1;
            Status     := Read_Failed;
         end if;
         return;
      end if;

      Last   := Fetch_Last;
      Status := Data_Available;
   end Read;

   overriding procedure Close (Src : in out Spool_Source) is
   begin
      if Src.Opened then
         Src.Handle.Release;
      end if;
      Src.Opened := False;
   end Close;

   overriding function Last_Error
     (Src : Spool_Source) return Smtplib.Errors.Error
   is
   begin
      if Src.Failed then
         return Smtplib.Errors.Make
           (Kind        => Smtplib.Errors.Unavailable,
            Domain      => Smtplib.Errors.Spooling_Domain,
            Phase       => Smtplib.Errors.Spooling_Phase,
            Message_Key => "smtplib.content-source.spool-failed");
      else
         return Source_Error ("smtplib.content-source.no-error");
      end if;
   end Last_Error;

end Smtplib.Message_Sources.Spooling;
