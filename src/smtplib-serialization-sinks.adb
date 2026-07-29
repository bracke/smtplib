with Smtplib.Protocol.Bdat;

package body Smtplib.Serialization.Sinks is

   package Bdat renames Smtplib.Protocol.Bdat;

   ---------------------------------------------------------------------------
   --  Counting sink
   ---------------------------------------------------------------------------

   overriding procedure Put
     (Sink : in out Counting_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean) is
   begin
      Sink.Total := Sink.Total + Smtplib.Octet_Count (Data'Length);
      Ok := True;
   end Put;

   function Count (Sink : Counting_Sink) return Smtplib.Octet_Count is
     (Sink.Total);

   ---------------------------------------------------------------------------
   --  Null sink
   ---------------------------------------------------------------------------

   overriding procedure Put
     (Sink : in out Null_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean) is
   begin
      Sink.Total := Sink.Total + Smtplib.Octet_Count (Data'Length);
      Ok := True;
   end Put;

   function Count (Sink : Null_Sink) return Smtplib.Octet_Count is (Sink.Total);

   ---------------------------------------------------------------------------
   --  Bounded-memory sink
   ---------------------------------------------------------------------------

   overriding procedure Put
     (Sink : in out Memory_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean) is
   begin
      if Sink.Overflow
        or else Sink.Used + Data'Length > Sink.Buffer'Length
      then
         Sink.Overflow := True;
         Ok := False;
         return;
      end if;
      if Data'Length > 0 then
         Sink.Buffer (Sink.Buffer'First + Sink.Used
                      .. Sink.Buffer'First + Sink.Used + Data'Length - 1) := Data;
         Sink.Used := Sink.Used + Data'Length;
      end if;
      Ok := True;
   end Put;

   function Length (Sink : Memory_Sink) return Natural is (Sink.Used);

   function Overflowed (Sink : Memory_Sink) return Boolean is (Sink.Overflow);

   function To_String (Sink : Memory_Sink) return String is
      Result : String (1 .. Sink.Used);
   begin
      for I in 1 .. Sink.Used loop
         Result (I) :=
           Character'Val (Natural (Sink.Buffer (Sink.Buffer'First + I - 1)));
      end loop;
      return Result;
   end To_String;

   ---------------------------------------------------------------------------
   --  Ada-stream sink
   ---------------------------------------------------------------------------

   overriding procedure Put
     (Sink : in out Stream_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean)
   is
      use Ada.Streams;
      Buf  : Stream_Element_Array
               (Stream_Element_Offset (1) .. Stream_Element_Offset (Data'Length));
      Idx  : Stream_Element_Offset := Buf'First;
   begin
      for O of Data loop
         Buf (Idx) := Stream_Element (O);
         Idx := Idx + 1;
      end loop;
      Ada.Streams.Write (Sink.Target.all, Buf);
      Sink.Total := Sink.Total + Smtplib.Octet_Count (Data'Length);
      Ok := True;
   exception
      when others =>
         Ok := False;
   end Put;

   function Count (Sink : Stream_Sink) return Smtplib.Octet_Count is
     (Sink.Total);

   ---------------------------------------------------------------------------
   --  Hashing sink
   ---------------------------------------------------------------------------

   overriding procedure Put
     (Sink : in out Hashing_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean) is
   begin
      Sink.Observer.Update (Data);
      Sink.Downstream.Put (Data, Ok);
      if Ok then
         Sink.Total := Sink.Total + Smtplib.Octet_Count (Data'Length);
      end if;
   end Put;

   function Count (Sink : Hashing_Sink) return Smtplib.Octet_Count is
     (Sink.Total);

   ---------------------------------------------------------------------------
   --  SMTP DATA adapter
   ---------------------------------------------------------------------------

   overriding procedure Put
     (Sink : in out Data_Adapter;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean) is
   begin
      Smtplib.Protocol.Data.Feed (Sink.Engine, Data, Sink.Downstream.all, Ok);
      if Ok then
         Sink.Total := Sink.Total + Smtplib.Octet_Count (Data'Length);
      end if;
   end Put;

   procedure Finish (Sink : in out Data_Adapter; Ok : out Boolean) is
   begin
      Smtplib.Protocol.Data.Finish (Sink.Engine, Sink.Downstream.all, Ok);
   end Finish;

   function Count (Sink : Data_Adapter) return Smtplib.Octet_Count is
     (Sink.Total);

   ---------------------------------------------------------------------------
   --  SMTP BDAT adapter
   ---------------------------------------------------------------------------

   --  Emit one chunk header plus its payload slice to the downstream sink.
   procedure Emit_Chunk
     (Sink   : in out Bdat_Adapter;
      Length : Natural;
      Last   : Boolean;
      Ok     : out Boolean) is
   begin
      declare
         Header : constant Smtplib.Octet_Array :=
           Bdat.Header (Smtplib.Octet_Count (Length), Last);
      begin
         Sink.Downstream.Put (Header, Ok);
      end;
      if Ok and then Length > 0 then
         Sink.Downstream.Put (Sink.Buffer (1 .. Length), Ok);
      end if;
   end Emit_Chunk;

   overriding procedure Put
     (Sink : in out Bdat_Adapter;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean)
   is
      Pos : Natural := Data'First;
   begin
      if Sink.Failed then
         Ok := False;
         return;
      end if;
      Ok := True;
      while Pos <= Data'Last loop
         declare
            Room : constant Natural := Sink.Chunk_Size - Sink.Held;
            Take : constant Natural := Natural'Min (Room, Data'Last - Pos + 1);
         begin
            Sink.Buffer (Sink.Held + 1 .. Sink.Held + Take) :=
              Data (Pos .. Pos + Take - 1);
            Sink.Held := Sink.Held + Take;
            Sink.Payload := Sink.Payload + Smtplib.Octet_Count (Take);
            Pos := Pos + Take;
            if Sink.Held = Sink.Chunk_Size then
               Emit_Chunk (Sink, Sink.Chunk_Size, Last => False, Ok => Ok);
               Sink.Held := 0;
               if not Ok then
                  Sink.Failed := True;
                  return;
               end if;
            end if;
         end;
      end loop;
   end Put;

   procedure Finish (Sink : in out Bdat_Adapter; Ok : out Boolean) is
   begin
      if Sink.Failed then
         Ok := False;
         return;
      end if;
      Emit_Chunk (Sink, Sink.Held, Last => True, Ok => Ok);
      Sink.Held := 0;
      if not Ok then
         Sink.Failed := True;
      end if;
   end Finish;

   function Payload_Count (Sink : Bdat_Adapter) return Smtplib.Octet_Count is
     (Sink.Payload);

end Smtplib.Serialization.Sinks;
