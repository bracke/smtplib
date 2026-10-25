package body Smtplib.Serialization.Sinks.Files is

   package IO renames Ada.Streams.Stream_IO;

   ------------
   -- Create --
   ------------

   procedure Create (Sink : in out File_Sink; Path : String) is
   begin
      if Sink.Is_Open then
         Close (Sink);
      end if;
      IO.Create (Sink.Handle, IO.Out_File, Path, Form => "shared=no");
      Sink.Is_Open := True;
      Sink.Total   := 0;
   exception
      when others =>
         Sink.Is_Open := False;
   end Create;

   --------------
   -- Is_Valid --
   --------------

   function Is_Valid (Sink : File_Sink) return Boolean is (Sink.Is_Open);

   ---------
   -- Put --
   ---------

   overriding procedure Put
     (Sink : in out File_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean)
   is
      use Ada.Streams;
      Buf : Stream_Element_Array
              (Stream_Element_Offset (1) .. Stream_Element_Offset (Data'Length));
      Idx : Stream_Element_Offset := Buf'First;
   begin
      if not Sink.Is_Open then
         Ok := False;
         return;
      end if;
      for O of Data loop
         Buf (Idx) := Stream_Element (O);
         Idx := Idx + 1;
      end loop;
      IO.Write (Sink.Handle, Buf);
      Sink.Total := Sink.Total + Smtplib.Octet_Count (Data'Length);
      Ok := True;
   exception
      when others =>
         Ok := False;
   end Put;

   -----------
   -- Close --
   -----------

   procedure Close (Sink : in out File_Sink) is
   begin
      if Sink.Is_Open then
         IO.Close (Sink.Handle);
         Sink.Is_Open := False;
      end if;
   exception
      when others =>
         Sink.Is_Open := False;
   end Close;

   -----------
   -- Count --
   -----------

   function Count (Sink : File_Sink) return Smtplib.Octet_Count is (Sink.Total);

end Smtplib.Serialization.Sinks.Files;
