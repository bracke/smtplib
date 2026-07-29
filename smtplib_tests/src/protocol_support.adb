--  Protocol_Support -- body.

package body Protocol_Support is

   use type Conns.Read_Status;
   use type Conns.Write_Status;
   use type R.Parse_Status;

   ---------------------------------------------------------------------------
   --  Octet/string helpers
   ---------------------------------------------------------------------------

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   function To_String (Data : Octet_Array) return String is
      Buf : String (1 .. Data'Length);
   begin
      for I in 0 .. Data'Length - 1 loop
         Buf (Buf'First + I) := Character'Val (Natural (Data (Data'First + I)));
      end loop;
      return Buf;
   end To_String;

   ---------------------------------------------------------------------------
   --  Capturing sink
   ---------------------------------------------------------------------------

   overriding procedure Put
     (Sink : in out Capturing_Sink;
      Data : Octet_Array;
      Ok   : out Boolean) is
   begin
      if Sink.Len + Data'Length > Max_Capture then
         Ok := False;
         return;
      end if;
      for B of Data loop
         Sink.Len := Sink.Len + 1;
         Sink.Data (Sink.Len) := B;
      end loop;
      Ok := True;
   end Put;

   function Captured (Sink : Capturing_Sink) return String is
     (To_String (Sink.Data (1 .. Sink.Len)));

   function Captured_Length (Sink : Capturing_Sink) return Natural is
     (Sink.Len);

   procedure Reset (Sink : in out Capturing_Sink) is
   begin
      Sink.Len := 0;
   end Reset;

   ---------------------------------------------------------------------------
   --  Failing sink
   ---------------------------------------------------------------------------

   function Make_Failing (Budget : Natural) return Failing_Sink is
     (Prot.Octet_Sink with Budget => Budget, Accepted => 0);

   overriding procedure Put
     (Sink : in out Failing_Sink;
      Data : Octet_Array;
      Ok   : out Boolean) is
   begin
      if Sink.Accepted + Data'Length > Sink.Budget then
         Ok := False;   --  refuse the whole slice; accept nothing further
         return;
      end if;
      Sink.Accepted := Sink.Accepted + Data'Length;
      Ok := True;
   end Put;

   function Accepted_By (Sink : Failing_Sink) return Natural is
     (Sink.Accepted);

   ---------------------------------------------------------------------------
   --  Connection sink
   ---------------------------------------------------------------------------

   overriding procedure Put
     (Sink : in out Connection_Sink;
      Data : Octet_Array;
      Ok   : out Boolean)
   is
      WR : Conns.Write_Result;
   begin
      Sink.Conn.Write_All (Data, WR);
      Ok := WR.Status = Conns.Fully_Written;
   end Put;

   ---------------------------------------------------------------------------
   --  Drive one reply
   ---------------------------------------------------------------------------

   procedure Drive_Reply
     (Conn   : in out SS.Scripted_Connection;
      Parser : in out R.Reply_Parser;
      Status : out R.Parse_Status)
   is
      Buf      : Octet_Array (1 .. 128);
      Last     : Natural;
      RS       : Conns.Read_Status;
      Consumed : Natural;
   begin
      while R.Status (Parser) = R.Incomplete loop
         Conn.Read (Buf, Last, RS);
         case RS is
            when Conns.Received =>
               R.Feed (Parser, Buf (Buf'First .. Last), Consumed);
            when Conns.End_Of_Stream | Conns.Read_Failed =>
               R.Notify_Closed (Parser);
               exit;
            when Conns.Read_Timed_Out | Conns.Read_Cancelled =>
               exit;
         end case;
      end loop;
      Status := R.Status (Parser);
   end Drive_Reply;

   ---------------------------------------------------------------------------
   --  BDAT acknowledger
   ---------------------------------------------------------------------------

   overriding procedure Await_Chunk_Ack
     (Ack    : in out Conn_Acknowledger;
      Result : out Bdat.Ack_Result)
   is
      PS : R.Parse_Status;
   begin
      R.Reset (Ack.Parser.all);
      Drive_Reply (Ack.Conn.all, Ack.Parser.all, PS);
      case PS is
         when R.Complete =>
            declare
               Rep : constant R.Reply := R.Current_Reply (Ack.Parser.all);
            begin
               if R.Is_Negative (Rep) then
                  Result := Bdat.Ack_Rejected;
               else
                  Result := Bdat.Ack_Accepted;
               end if;
            end;
         when others =>
            Result := Bdat.Ack_Lost;
      end case;
   end Await_Chunk_Ack;

end Protocol_Support;
