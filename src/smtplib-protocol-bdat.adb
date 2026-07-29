--  Smtplib.Protocol.Bdat -- body: length-exact chunk framing and correlation.
with Smtplib.Protocol.Commands;

package body Smtplib.Protocol.Bdat is

   package Cmd renames Smtplib.Protocol.Commands;

   ---------------------------------------------------------------------------
   --  Pure framing helpers
   ---------------------------------------------------------------------------

   function Chunk_Count
     (Total : Smtplib.Octet_Count; Chunk_Size : Positive) return Positive is
     (if Total = 0 then 1
      else Positive
             ((Total + Smtplib.Octet_Count (Chunk_Size) - 1)
              / Smtplib.Octet_Count (Chunk_Size)));

   Empty_Octets : constant Smtplib.Octet_Array (1 .. 0) := [others => 0];

   function Header
     (Length : Smtplib.Octet_Count; Last : Boolean) return Smtplib.Octet_Array
   is
      C : constant Cmd.Command := Cmd.Bdat (Length, Last);
   begin
      if Cmd.Is_Valid (C) then
         return Cmd.Wire (C);
      else
         return Empty_Octets;
      end if;
   end Header;

   ---------------------------------------------------------------------------
   --  Header emission
   ---------------------------------------------------------------------------

   procedure Put_Header
     (Sink   : in out Smtplib.Protocol.Octet_Sink'Class;
      Length : Smtplib.Octet_Count;
      Last   : Boolean;
      Ok     : out Boolean)
   is
      C : constant Cmd.Command := Cmd.Bdat (Length, Last);
   begin
      if not Cmd.Is_Valid (C) then
         Ok := False;
         return;
      end if;
      Sink.Put (Cmd.Wire (C), Ok);
   end Put_Header;

   --  The payload length of the chunk starting at the given remaining count.
   function This_Chunk
     (Remaining : Smtplib.Octet_Count; Chunk_Size : Positive) return Natural is
     (if Remaining >= Smtplib.Octet_Count (Chunk_Size) then Chunk_Size
      else Natural (Remaining));

   ---------------------------------------------------------------------------
   --  Frame (no correlation)
   ---------------------------------------------------------------------------

   procedure Frame
     (Message    : Smtplib.Octet_Array;
      Chunk_Size : Positive;
      Sink       : in out Smtplib.Protocol.Octet_Sink'Class;
      Ok         : out Boolean;
      Emitted    : out Smtplib.Octet_Count)
   is
      Offset    : Natural := Message'First;
      Remaining : Smtplib.Octet_Count := Message'Length;
      This_Len  : Natural;
      Last      : Boolean;
   begin
      Ok := True;
      Emitted := 0;
      loop
         This_Len := This_Chunk (Remaining, Chunk_Size);
         Last := Remaining <= Smtplib.Octet_Count (Chunk_Size);

         Put_Header (Sink, Smtplib.Octet_Count (This_Len), Last, Ok);
         if not Ok then
            return;
         end if;
         if This_Len > 0 then
            Sink.Put (Message (Offset .. Offset + This_Len - 1), Ok);
            if not Ok then
               return;
            end if;
         end if;

         Emitted := Emitted + Smtplib.Octet_Count (This_Len);
         Offset := Offset + This_Len;
         Remaining := Remaining - Smtplib.Octet_Count (This_Len);
         exit when Last;
      end loop;
   end Frame;

   ---------------------------------------------------------------------------
   --  Correlated send
   ---------------------------------------------------------------------------

   procedure Send_Message
     (Message    : Smtplib.Octet_Array;
      Chunk_Size : Positive;
      Sink       : in out Smtplib.Protocol.Octet_Sink'Class;
      Ack        : in out Chunk_Acknowledger'Class;
      Outcome    : out Send_Outcome;
      Emitted    : out Smtplib.Octet_Count)
   is
      Offset    : Natural := Message'First;
      Remaining : Smtplib.Octet_Count := Message'Length;
      This_Len  : Natural;
      Last      : Boolean;
      Chunk_Ok  : Boolean;
      Ack_Res   : Ack_Result;
   begin
      Emitted := 0;
      loop
         This_Len := This_Chunk (Remaining, Chunk_Size);
         Last := Remaining <= Smtplib.Octet_Count (Chunk_Size);

         --  Emit this chunk: header, then the exact declared payload.
         Put_Header (Sink, Smtplib.Octet_Count (This_Len), Last, Chunk_Ok);
         if Chunk_Ok and then This_Len > 0 then
            Sink.Put (Message (Offset .. Offset + This_Len - 1), Chunk_Ok);
         end if;
         if not Chunk_Ok then
            Outcome := Send_Failed;
            return;
         end if;
         Emitted := Emitted + Smtplib.Octet_Count (This_Len);

         --  Correlate this chunk with its single reply before the next.
         Await_Chunk_Ack (Ack, Ack_Res);
         case Ack_Res is
            when Ack_Accepted =>
               null;
            when Ack_Rejected =>
               Outcome := Chunk_Rejected;
               return;
            when Ack_Lost =>
               --  Loss before the reply (after LAST bytes, especially): the
               --  server may or may not have taken responsibility.
               Outcome := Ack_Unknown;
               return;
         end case;

         Offset := Offset + This_Len;
         Remaining := Remaining - Smtplib.Octet_Count (This_Len);
         exit when Last;
      end loop;
      Outcome := All_Accepted;
   end Send_Message;

end Smtplib.Protocol.Bdat;
