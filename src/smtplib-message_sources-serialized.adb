package body Smtplib.Message_Sources.Serialized is

   Scan_Chunk : constant := 4096;

   CR  : constant Octet := Character'Pos (ASCII.CR);
   LF  : constant Octet := Character'Pos (ASCII.LF);
   HT  : constant Octet := Character'Pos (ASCII.HT);
   SP  : constant Octet := Character'Pos (' ');
   NUL : constant Octet := 0;
   Colon : constant Octet := Character'Pos (':');

   ---------------------------------------------------------------------------
   --  Streaming classifier state -- O(1) memory, no whole-message buffering.
   --  It validates the header-block shape (each header line is a field or a
   --  continuation, terminated by a blank line) and classifies line endings.
   ---------------------------------------------------------------------------

   type Scanner is record
      Prev_CR      : Boolean := False;
      Line_Len     : Natural := 0;
      Line_Colon   : Boolean := False;
      Line_Cont    : Boolean := False;   --  starts with SP/HT (folded line)
      Field_Lines  : Natural := 0;
      Header_Done  : Boolean := False;
      Header_Valid : Boolean := True;
      Saw_Bare     : Boolean := False;
      Saw_Nul      : Boolean := False;
   end record;

   procedure End_Line (S : in out Scanner) is
   begin
      if not S.Header_Done then
         if S.Line_Len = 0 then
            S.Header_Done := True;             --  blank line ends the headers
         else
            S.Field_Lines := S.Field_Lines + 1;
            if not (S.Line_Colon or else S.Line_Cont) then
               S.Header_Valid := False;        --  not a field, not a fold
            end if;
         end if;
      end if;
      S.Line_Len   := 0;
      S.Line_Colon := False;
      S.Line_Cont  := False;
   end End_Line;

   procedure Feed (S : in out Scanner; B : Octet) is
   begin
      if S.Prev_CR then
         S.Prev_CR := False;
         if B = LF then
            End_Line (S);                      --  proper CRLF
            return;
         else
            S.Saw_Bare := True;                --  bare CR ended a line
            End_Line (S);
            --  fall through: B starts a new line
         end if;
      end if;

      if B = CR then
         S.Prev_CR := True;
         return;                               --  wait for a partner LF
      elsif B = LF then
         S.Saw_Bare := True;                   --  bare LF
         End_Line (S);
         return;
      end if;

      --  Ordinary content octet on the current line.
      if B = NUL then
         S.Saw_Nul := True;
      end if;
      if S.Line_Len = 0 then
         S.Line_Cont := (B = SP or else B = HT);
      elsif B = Colon then
         S.Line_Colon := True;
      end if;
      S.Line_Len := S.Line_Len + 1;
   end Feed;

   procedure Finish (S : in out Scanner) is
   begin
      if S.Prev_CR then
         S.Saw_Bare := True;
         S.Prev_CR  := False;
         End_Line (S);
      elsif S.Line_Len > 0 then
         End_Line (S);                         --  unterminated trailing line
      end if;
   end Finish;

   ---------------------------------------------------------------------------
   --  Build
   ---------------------------------------------------------------------------

   procedure Build
     (Msg        : in out Serialized_Message;
      Mode       : Validation_Mode;
      Context    : Operation_Context;
      Charset    : Header_Charset    := Ascii_Headers;
      Transport  : Body_Transport    := Seven_Bit;
      Line_State : Line_Ending_State := Crlf_Canonical;
      Result     : out Validation_Outcome)
   is
   begin
      Msg.Mode       := Mode;
      Msg.Charset    := Charset;
      Msg.Transport  := Transport;
      Msg.Line_State := Line_State;
      Msg.Byte_Size  := Msg.Content.Size;
      Msg.Repeat     := Msg.Content.Repeatability;
      Msg.Unsafe     := Smtplib.Unsafe.No_Unsafe_Choices;

      if Mode = Trust_Unsafe then
         Msg.Valid := True;
         Msg.Unsafe (Smtplib.Unsafe.Trusted_Raw_Message) := True;
         Result    := Accepted;
         return;
      end if;

      declare
         Open_R    : Open_Outcome;
         Chunk     : Octet_Array (1 .. Scan_Chunk);
         Last      : Natural;
         Status    : Read_Outcome;
         S         : Scanner;
         Total     : Octet_Count := 0;
         Cap       : constant Octet_Count :=
           Octet_Count (Context.Limits.Max_Message_Size);
         Too_Large : Boolean := False;
         Read_Bad  : Boolean := False;
      begin
         Msg.Content.Open (Context, Open_R);
         if Open_R /= Opened then
            Msg.Valid := False;
            Result    := Rejected;
            return;
         end if;

         Scan_Loop :
         loop
            Msg.Content.Read (Chunk, Last, Status);
            case Status is
               when Data_Available =>
                  for I in Chunk'First .. Last loop
                     Feed (S, Chunk (I));
                  end loop;
                  Total := Total + Octet_Count (Last - Chunk'First + 1);
                  if Total > Cap then
                     Too_Large := True;
                     exit Scan_Loop;
                  end if;
                  --  Header_Block mode need not read past the header block.
                  if Mode = Header_Block and then S.Header_Done then
                     exit Scan_Loop;
                  end if;
               when End_Of_Data =>
                  exit Scan_Loop;
               when Read_Timed_Out | Read_Cancelled | Read_Failed =>
                  Read_Bad := True;
                  exit Scan_Loop;
            end case;
         end loop Scan_Loop;

         Msg.Content.Close;
         Finish (S);

         Msg.Line_State :=
           (if S.Saw_Bare then Needs_Canonicalization else Crlf_Canonical);

         if Too_Large or else Read_Bad then
            Msg.Valid := False;
         else
            case Mode is
               when Full | Header_Block =>
                  Msg.Valid :=
                    S.Header_Done and then S.Field_Lines >= 1
                    and then S.Header_Valid and then not S.Saw_Nul;
               when Line_Endings =>
                  Msg.Valid := not S.Saw_Nul;
               when Trust_Unsafe =>
                  Msg.Valid := True;   --  handled above; unreachable here
            end case;
         end if;
      end;

      Result := (if Msg.Valid then Accepted else Rejected);
   end Build;

   ---------------------------------------------------------------------------
   --  Accessors
   ---------------------------------------------------------------------------

   function Mode_Of (Msg : Serialized_Message) return Validation_Mode is
     (Msg.Mode);

   function Charset_Of (Msg : Serialized_Message) return Header_Charset is
     (Msg.Charset);

   function Requires_Smtputf8 (Msg : Serialized_Message) return Boolean is
     (Msg.Charset = Utf8_Headers);

   function Transport_Of (Msg : Serialized_Message) return Body_Transport is
     (Msg.Transport);

   function Line_Endings_Of
     (Msg : Serialized_Message) return Line_Ending_State is (Msg.Line_State);

   function Is_Valid (Msg : Serialized_Message) return Boolean is (Msg.Valid);

   function Size_Of (Msg : Serialized_Message) return Size_Estimate is
     (Msg.Byte_Size);

   function Repeatability_Of
     (Msg : Serialized_Message) return Source_Repeatability is (Msg.Repeat);

   function Unsafe_Choices
     (Msg : Serialized_Message) return Smtplib.Unsafe.Unsafe_Choice_Set is
     (Msg.Unsafe);

   function Source (Msg : Serialized_Message) return access Content_Source'Class
   is (Msg.Content);

   ---------------------------------------------------------------------------
   --  Nested serialized source (delegates to the message's content)
   ---------------------------------------------------------------------------

   overriding function Capabilities
     (Src : Nested_Source) return Source_Capabilities
   is (Src.Message.Content.Capabilities);

   overriding procedure Open
     (Src     : in out Nested_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome)
   is
   begin
      Src.Message.Content.Open (Context, Result);
   end Open;

   overriding procedure Read
     (Src    : in out Nested_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome)
   is
   begin
      Src.Message.Content.Read (Into, Last, Status);
   end Read;

   overriding procedure Close (Src : in out Nested_Source) is
   begin
      Src.Message.Content.Close;
   end Close;

   overriding function Last_Error
     (Src : Nested_Source) return Smtplib.Errors.Error
   is (Src.Message.Content.Last_Error);

end Smtplib.Message_Sources.Serialized;
