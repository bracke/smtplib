--  Smtplib.Internal.Buffers -- bounded octet FIFO buffers for the session and
--  reply plumbing (section 14).
--
--  The session that drives a connection needs to accumulate octets read from the
--  wire and feed them to the reply parser, and to stage octets to write. Both
--  are FIFO byte streams with a fixed maximum size: they must never reallocate
--  or grow, however hostile the peer. This package supplies a generic bounded
--  octet FIFO with a compile-time capacity -- a ring buffer that appends at the
--  tail and consumes from the head, drops nothing silently (Append reports
--  exactly how many octets it accepted), and holds no heap storage.
--
--  It is part of the internal implementation layer: depended on by session and
--  protocol units, never re-exported from a public spec.
package Smtplib.Internal.Buffers is

   pragma Preelaborate;

   generic
      --  The fixed maximum number of octets the buffer can hold at once.
      Capacity : Positive;
   package Octet_Fifo is

      subtype Count_Type is Natural range 0 .. Capacity;

      --  A bounded first-in first-out octet buffer.
      type Buffer is private;

      --  A fresh empty buffer.
      Empty : constant Buffer;

      --  The number of octets currently buffered (available to Take).
      --  @param B The buffer to measure.
      --  @return The unread octet count.
      function Length (B : Buffer) return Count_Type;

      --  The number of octets that can still be appended.
      --  @param B The buffer to measure.
      --  @return Capacity - Length (B).
      function Free (B : Buffer) return Count_Type;

      --  Whether the buffer holds no octets.
      function Is_Empty (B : Buffer) return Boolean;

      --  Whether the buffer is at capacity.
      function Is_Full (B : Buffer) return Boolean;

      --  Append octets at the tail. Exactly Min (Data'Length, Free (B)) octets
      --  are stored; Accepted reports that count, so a caller always knows
      --  whether the buffer took the whole slice. Never grows or reallocates.
      --  @param B The buffer, extended in place.
      --  @param Data The octets to append.
      --  @param Accepted The number of octets actually stored.
      procedure Append
        (B : in out Buffer; Data : Octet_Array; Accepted : out Natural)
        with Post => Accepted <= Data'Length;

      --  Remove octets from the head into Into, in FIFO order. Up to
      --  Min (Into'Length, Length (B)) octets are moved; Last is the index of
      --  the last octet written (Into'First - 1 when none were available).
      --  @param B The buffer, consumed in place.
      --  @param Into The destination buffer.
      --  @param Last The index of the last octet written.
      procedure Take
        (B : in out Buffer; Into : out Octet_Array; Last : out Natural);

      --  Discard all buffered octets.
      --  @param B The buffer, emptied in place.
      procedure Clear (B : in out Buffer);

      --  The octet at a one-based FIFO position without consuming it (position 1
      --  is the next octet Take would return).
      --  @param B The buffer to read.
      --  @param Index The one-based position from the head.
      --  @return The octet at that position.
      function Peek (B : Buffer; Index : Positive) return Octet
        with Pre => Index <= Length (B);

   private

      subtype Store_Index is Natural range 0 .. Capacity - 1;

      type Store_Array is array (Store_Index) of Octet;

      type Buffer is record
         Data  : Store_Array := [others => 0];
         Head  : Store_Index := 0;
         Count : Count_Type  := 0;
      end record;

      Empty : constant Buffer :=
        (Data => [others => 0], Head => 0, Count => 0);

      function Length (B : Buffer) return Count_Type is (B.Count);
      function Free (B : Buffer) return Count_Type is (Capacity - B.Count);
      function Is_Empty (B : Buffer) return Boolean is (B.Count = 0);
      function Is_Full (B : Buffer) return Boolean is (B.Count = Capacity);

      function Peek (B : Buffer; Index : Positive) return Octet is
        (B.Data ((B.Head + (Index - 1)) mod Capacity));

   end Octet_Fifo;

end Smtplib.Internal.Buffers;
