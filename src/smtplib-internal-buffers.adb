--  Smtplib.Internal.Buffers -- bodies for the bounded octet FIFO.

package body Smtplib.Internal.Buffers is

   package body Octet_Fifo is

      procedure Append
        (B : in out Buffer; Data : Octet_Array; Accepted : out Natural)
      is
         Room : constant Count_Type := Capacity - B.Count;
         Take_N : constant Natural := Natural'Min (Data'Length, Room);
         Tail : Store_Index;
      begin
         for Offset in 0 .. Take_N - 1 loop
            Tail := (B.Head + B.Count) mod Capacity;
            B.Data (Tail) := Data (Data'First + Offset);
            B.Count := B.Count + 1;
         end loop;
         Accepted := Take_N;
      end Append;

      procedure Take
        (B : in out Buffer; Into : out Octet_Array; Last : out Natural)
      is
         Move_N : constant Natural := Natural'Min (Into'Length, B.Count);
      begin
         Into := [others => 0];
         for Offset in 0 .. Move_N - 1 loop
            Into (Into'First + Offset) := B.Data (B.Head);
            B.Head := (B.Head + 1) mod Capacity;
            B.Count := B.Count - 1;
         end loop;
         Last := Into'First + Move_N - 1;
      end Take;

      procedure Clear (B : in out Buffer) is
      begin
         B.Head := 0;
         B.Count := 0;
      end Clear;

   end Octet_Fifo;

end Smtplib.Internal.Buffers;
