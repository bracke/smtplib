--  Scripted_Servers -- body of the deterministic scripted SMTP server.

package body Scripted_Servers is

   use type Net.Monotonic_Instant;
   use type Conns.Read_Status;

   CR : constant Octet := 13;
   LF : constant Octet := 10;

   ---------------------------------------------------------------------------
   --  Octet/String conversions
   ---------------------------------------------------------------------------

   function As_Octets (S : String) return Octet_Array is
      Result : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Result (Result'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Result;
   end As_Octets;

   function As_String (Bytes : Octet_Array) return String is
      Result : String (1 .. Bytes'Length);
   begin
      for I in 0 .. Bytes'Length - 1 loop
         Result (Result'First + I) :=
           Character'Val (Natural (Bytes (Bytes'First + I)));
      end loop;
      return Result;
   end As_String;

   function Img (Code : Positive) return String is
      Raw : constant String := Positive'Image (Code);
   begin
      return Raw (Raw'First + 1 .. Raw'Last);
   end Img;

   ---------------------------------------------------------------------------
   --  Reply-building helpers
   ---------------------------------------------------------------------------

   function Line (Code : Positive; Text : String) return String is
     (Img (Code) & " " & Text & CRLF);

   function Cont (Code : Positive; Text : String) return String is
     (Img (Code) & "-" & Text & CRLF);

   ---------------------------------------------------------------------------
   --  Matchers
   ---------------------------------------------------------------------------

   function Match_Anything return Command_Matcher is
     (Kind => Match_Any);

   function Exact (Text : String) return Command_Matcher is
     (Kind => Match_Exact, Text => Match_Store.Of_String (Text));

   function Prefix (Text : String) return Command_Matcher is
     (Kind => Match_Prefix, Text => Match_Store.Of_String (Text));

   function Satisfies (Pred : Command_Predicate) return Command_Matcher is
     (Kind => Match_Pred, Pred => Pred);

   function Matches (M : Command_Matcher; Command : String) return Boolean is
   begin
      case M.Kind is
         when Match_Any =>
            return True;
         when Match_Exact =>
            return Command = Match_Store.To_String (M.Text);
         when Match_Prefix =>
            declare
               P : constant String := Match_Store.To_String (M.Text);
            begin
               return Command'Length >= P'Length
                 and then Command (Command'First .. Command'First + P'Length - 1)
                          = P;
            end;
         when Match_Pred =>
            return M.Pred /= null and then M.Pred (Command);
      end case;
   end Matches;

   ---------------------------------------------------------------------------
   --  Step constructors
   ---------------------------------------------------------------------------

   function Speak
     (Reply     : String;
      Fragments : Positive  := 1;
      Delay_By  : Duration  := 0.0) return Step is
     (Kind        => Kind_Speak,
      Matcher     => (Kind => Match_Any),
      Reply       => Reply_Text.Of_String (Reply),
      Final       => Reply_Text.Empty,
      Fragments   => Fragments,
      Delay_By    => Delay_By,
      Capture     => False,
      Close_After => False);

   function On_Command
     (Matcher    : Command_Matcher;
      Reply      : String;
      Fragments  : Positive  := 1;
      Delay_By   : Duration  := 0.0;
      Capture    : Boolean   := False;
      Then_Close : Boolean   := False) return Step is
     (Kind        => Kind_Command,
      Matcher     => Matcher,
      Reply       => Reply_Text.Of_String (Reply),
      Final       => Reply_Text.Empty,
      Fragments   => Fragments,
      Delay_By    => Delay_By,
      Capture     => Capture,
      Close_After => Then_Close);

   function Expect_Response (Reply : String) return Step is
     (On_Command (Match_Anything, Reply, Capture => True));

   function On_Starttls
     (Matcher : Command_Matcher := Match_Anything;
      Reply   : String := "") return Step is
     (Kind        => Kind_Starttls,
      Matcher     => Matcher,
      Reply       => Reply_Text.Of_String (Reply),
      Final       => Reply_Text.Empty,
      Fragments   => 1,
      Delay_By    => 0.0,
      Capture     => False,
      Close_After => False);

   function On_Data
     (Matcher      : Command_Matcher := Match_Anything;
      Intermediate : String := "";
      Final        : String := "";
      Then_Close   : Boolean := False) return Step is
     (Kind        => Kind_Data,
      Matcher     => Matcher,
      Reply       => Reply_Text.Of_String (Intermediate),
      Final       => Reply_Text.Of_String (Final),
      Fragments   => 1,
      Delay_By    => 0.0,
      Capture     => False,
      Close_After => Then_Close);

   function On_Bdat
     (Matcher    : Command_Matcher := Match_Anything;
      Reply      : String := "";
      Then_Close : Boolean := False) return Step is
     (Kind        => Kind_Bdat,
      Matcher     => Matcher,
      Reply       => Reply_Text.Of_String (Reply),
      Final       => Reply_Text.Empty,
      Fragments   => 1,
      Delay_By    => 0.0,
      Capture     => False,
      Close_After => Then_Close);

   function Hang_Up return Step is
     (Kind        => Kind_Hang_Up,
      Matcher     => (Kind => Match_Any),
      Reply       => Reply_Text.Empty,
      Final       => Reply_Text.Empty,
      Fragments   => 1,
      Delay_By    => 0.0,
      Capture     => False,
      Close_After => False);

   ---------------------------------------------------------------------------
   --  Scripts
   ---------------------------------------------------------------------------

   function "&" (Left : Script; Right : Step) return Script is
   begin
      if Left.Count = Max_Steps then
         return Left;
      end if;
      return Result : Script := Left do
         Result.Count := Left.Count + 1;
         Result.Items (Result.Count) := Right;
      end return;
   end "&";

   ---------------------------------------------------------------------------
   --  Output staging
   ---------------------------------------------------------------------------

   procedure Push_Chunk
     (Conn    : in out Scripted_Connection;
      Bytes   : Octet_Array;
      Release : Net.Monotonic_Instant)
   is
      Slot : Positive;
   begin
      if Conn.Chunk_Count = Max_Output_Chunks then
         return;
      end if;
      Slot := (Conn.Head - 1 + Conn.Chunk_Count) mod Max_Output_Chunks + 1;
      Conn.Chunks (Slot).Len := Bytes'Length;
      Conn.Chunks (Slot).Pos := 0;
      Conn.Chunks (Slot).Release_At := Release;
      Conn.Chunks (Slot).Data (1 .. Bytes'Length) := Bytes;
      Conn.Chunk_Count := Conn.Chunk_Count + 1;
   end Push_Chunk;

   procedure Stage_Bytes
     (Conn      : in out Scripted_Connection;
      Bytes     : Octet_Array;
      Fragments : Positive;
      Delay_By  : Duration)
   is
      Now    : constant Net.Monotonic_Instant := Conn.Now;
      Length : constant Natural := Bytes'Length;
      Base   : constant Natural := Length / Fragments;
      Extra  : constant Natural := Length mod Fragments;
      Offset : Natural := Bytes'First;
   begin
      if Length = 0 then
         return;
      end if;
      for K in 1 .. Fragments loop
         declare
            Size    : constant Natural := Base + (if K <= Extra then 1 else 0);
            Release : constant Net.Monotonic_Instant := Now + (Delay_By * K);
         begin
            if Size > 0 then
               Push_Chunk (Conn, Bytes (Offset .. Offset + Size - 1), Release);
               Offset := Offset + Size;
            end if;
         end;
      end loop;
   end Stage_Bytes;

   procedure Stage_Text
     (Conn      : in out Scripted_Connection;
      Text      : Reply_Text.Bounded_String;
      Fragments : Positive := 1;
      Delay_By  : Duration := 0.0) is
   begin
      Stage_Bytes (Conn, As_Octets (Reply_Text.To_String (Text)), Fragments,
                   Delay_By);
   end Stage_Text;

   ---------------------------------------------------------------------------
   --  Input handling
   ---------------------------------------------------------------------------

   procedure Feed_Input
     (Conn : in out Scripted_Connection; Data : Octet_Array)
   is
      Free : constant Natural := Max_Input - Conn.In_Len;
      Take : constant Natural := Natural'Min (Data'Length, Free);
   begin
      for I in 0 .. Take - 1 loop
         Conn.In_Buf (Conn.In_Len + 1 + I) := Data (Data'First + I);
      end loop;
      Conn.In_Len := Conn.In_Len + Take;
   end Feed_Input;

   procedure Consume_Input (Conn : in out Scripted_Connection; Count : Natural)
   is
   begin
      for I in 1 .. Conn.In_Len - Count loop
         Conn.In_Buf (I) := Conn.In_Buf (I + Count);
      end loop;
      Conn.In_Len := Conn.In_Len - Count;
   end Consume_Input;

   --  The one-based index in In_Buf of the LF terminating the first CRLF, or 0.
   function Find_CRLF (Conn : Scripted_Connection) return Natural is
   begin
      for I in 2 .. Conn.In_Len loop
         if Conn.In_Buf (I - 1) = CR and then Conn.In_Buf (I) = LF then
            return I;
         end if;
      end loop;
      return 0;
   end Find_CRLF;

   procedure Append_Body
     (Conn : in out Scripted_Connection; Bytes : Octet_Array) is
   begin
      for B of Bytes loop
         if Conn.Body_Len < Max_Body_Bytes then
            Conn.Body_Len := Conn.Body_Len + 1;
            Conn.Body_Buf (Conn.Body_Len) := B;
         end if;
      end loop;
   end Append_Body;

   procedure Append_Bdat
     (Conn : in out Scripted_Connection; Bytes : Octet_Array) is
   begin
      for B of Bytes loop
         if Conn.Bdat_Len < Max_Body_Bytes then
            Conn.Bdat_Len := Conn.Bdat_Len + 1;
            Conn.Bdat_Buf (Conn.Bdat_Len) := B;
         end if;
      end loop;
   end Append_Bdat;

   function Parse_Bdat_Size (Command : String) return Natural is
      Index : Integer := Command'First;
      Value : Natural := 0;
   begin
      while Index <= Command'Last
        and then (Command (Index) < '0' or else Command (Index) > '9')
      loop
         Index := Index + 1;
      end loop;
      while Index <= Command'Last and then Command (Index) in '0' .. '9' loop
         Value :=
           Value * 10 + (Character'Pos (Command (Index)) - Character'Pos ('0'));
         Index := Index + 1;
      end loop;
      return Value;
   end Parse_Bdat_Size;

   ---------------------------------------------------------------------------
   --  Script advancement
   ---------------------------------------------------------------------------

   --  Auto-fire the leading steps that need no client command: unsolicited
   --  speech and hang-ups. Stops at the first step that awaits a command.
   procedure Prime (Conn : in out Scripted_Connection) is
   begin
      while Conn.Next_Step <= Conn.Steps.Count loop
         declare
            S : Step renames Conn.Steps.Items (Conn.Next_Step);
         begin
            case S.Kind is
               when Kind_Speak =>
                  Stage_Text (Conn, S.Reply, S.Fragments, S.Delay_By);
                  if S.Close_After then
                     Conn.Pending_Close := True;
                  end if;
                  Conn.Next_Step := Conn.Next_Step + 1;
               when Kind_Hang_Up =>
                  Conn.Closed := True;
                  Conn.Next_Step := Conn.Next_Step + 1;
               when others =>
                  exit;
            end case;
         end;
      end loop;
   end Prime;

   procedure Advance_Step (Conn : in out Scripted_Connection) is
   begin
      Conn.Next_Step := Conn.Next_Step + 1;
      Prime (Conn);
   end Advance_Step;

   procedure Finish_Bdat (Conn : in out Scripted_Connection) is
   begin
      Conn.Mode := Awaiting_Command;
      if Conn.Pending_Close then
         Conn.Closed := True;
         Conn.Pending_Close := False;
      else
         Stage_Text (Conn, Conn.Pending_Final);
      end if;
   end Finish_Bdat;

   procedure Handle_Command
     (Conn : in out Scripted_Connection; Line_End : Positive)
   is
      Command : constant String := As_String (Conn.In_Buf (1 .. Line_End - 2));
   begin
      Consume_Input (Conn, Line_End);

      if Conn.Next_Step > Conn.Steps.Count then
         Conn.Unexpected := True;
         return;
      end if;

      declare
         S : Step renames Conn.Steps.Items (Conn.Next_Step);
      begin
         if S.Kind in Kind_Speak | Kind_Hang_Up then
            Conn.Unexpected := True;
            return;
         end if;
         if not Matches (S.Matcher, Command) then
            Conn.Unexpected := True;
            return;
         end if;

         case S.Kind is
            when Kind_Command =>
               if S.Capture and then Conn.Auth_Count < Max_Auth_Responses then
                  Conn.Auth_Count := Conn.Auth_Count + 1;
                  Conn.Auth (Conn.Auth_Count) := Auth_Text.Clamp (Command);
               end if;
               Stage_Text (Conn, S.Reply, S.Fragments, S.Delay_By);
               Conn.Pending_Close := S.Close_After;
               Advance_Step (Conn);
            when Kind_Starttls =>
               Stage_Text (Conn, S.Reply);
               Conn.Tls_Active := True;
               Advance_Step (Conn);
            when Kind_Data =>
               Stage_Text (Conn, S.Reply);
               Conn.Pending_Final := S.Final;
               Conn.Pending_Close := S.Close_After;
               Conn.Body_Len := 0;
               Conn.Mode := Collecting_Data;
               Advance_Step (Conn);
            when Kind_Bdat =>
               Conn.Bdat_Remaining := Parse_Bdat_Size (Command);
               Conn.Pending_Final := S.Reply;
               Conn.Pending_Close := S.Close_After;
               Conn.Mode := Collecting_Bdat;
               Advance_Step (Conn);
               if Conn.Bdat_Remaining = 0 then
                  Finish_Bdat (Conn);
               end if;
            when Kind_Speak | Kind_Hang_Up =>
               Conn.Unexpected := True;
         end case;
      end;
   end Handle_Command;

   procedure Handle_Data_Line
     (Conn : in out Scripted_Connection; Line_End : Positive)
   is
      Text : constant String := As_String (Conn.In_Buf (1 .. Line_End - 2));
   begin
      Consume_Input (Conn, Line_End);
      if Text = "." then
         Conn.Txn_Count := Conn.Txn_Count + 1;
         Conn.Mode := Awaiting_Command;
         if Conn.Pending_Close then
            Conn.Closed := True;
            Conn.Pending_Close := False;
         else
            Stage_Text (Conn, Conn.Pending_Final);
         end if;
      else
         declare
            Content : constant String :=
              (if Text'Length >= 1 and then Text (Text'First) = '.'
               then Text (Text'First + 1 .. Text'Last)
               else Text);
         begin
            Append_Body (Conn, As_Octets (Content));
            Append_Body (Conn, As_Octets (CRLF));
         end;
      end if;
   end Handle_Data_Line;

   --  Drive the script forward from the buffered client input until no further
   --  progress can be made without more bytes.
   procedure Pump (Conn : in out Scripted_Connection) is
      Progress : Boolean := True;
   begin
      while Progress loop
         Progress := False;
         case Conn.Mode is
            when Awaiting_Command =>
               declare
                  Line_End : constant Natural := Find_CRLF (Conn);
               begin
                  if Line_End > 0 then
                     Handle_Command (Conn, Line_End);
                     Progress := True;
                  end if;
               end;
            when Collecting_Data =>
               declare
                  Line_End : constant Natural := Find_CRLF (Conn);
               begin
                  if Line_End > 0 then
                     Handle_Data_Line (Conn, Line_End);
                     Progress := True;
                  end if;
               end;
            when Collecting_Bdat =>
               if Conn.Bdat_Remaining = 0 then
                  Finish_Bdat (Conn);
                  Progress := True;
               elsif Conn.In_Len > 0 then
                  declare
                     Take : constant Natural :=
                       Natural'Min (Conn.In_Len, Conn.Bdat_Remaining);
                  begin
                     Append_Bdat (Conn, Conn.In_Buf (1 .. Take));
                     Consume_Input (Conn, Take);
                     Conn.Bdat_Remaining := Conn.Bdat_Remaining - Take;
                     if Conn.Bdat_Remaining = 0 then
                        Finish_Bdat (Conn);
                     end if;
                     Progress := True;
                  end;
               end if;
         end case;
      end loop;
   end Pump;

   ---------------------------------------------------------------------------
   --  Public operations
   ---------------------------------------------------------------------------

   procedure Open
     (Conn          : out Scripted_Connection;
      Steps         : Script;
      Deadline      : Net.Deadline := Net.No_Deadline;
      Read_Fragment : Positive := Positive'Last;
      Accept_Budget : Natural := Natural'Last) is
   begin
      Conn.Now := Net.Epoch;
      Conn.Deadline := Deadline;
      Conn.Read_Fragment := Read_Fragment;
      Conn.Accept_Budget := Accept_Budget;
      Conn.Steps := Steps;
      Conn.Next_Step := 1;
      Prime (Conn);
   end Open;

   procedure Advance (Conn : in out Scripted_Connection; Span : Duration) is
   begin
      Conn.Now := Conn.Now + Span;
   end Advance;

   procedure Cancel (Conn : in out Scripted_Connection) is
   begin
      Conn.Cancelled := True;
   end Cancel;

   overriding procedure Read
     (Conn   : in out Scripted_Connection;
      Into   : out Octet_Array;
      Last   : out Natural;
      Result : out Conns.Read_Status)
   is
      Now : constant Net.Monotonic_Instant := Conn.Now;
   begin
      Into := [others => 0];
      Last := (if Into'First = Natural'First then 0 else Into'First - 1);

      if Conn.Cancelled then
         Result := Conns.Read_Cancelled;
         return;
      end if;

      --  Drop fully-consumed head chunks.
      while Conn.Chunk_Count > 0
        and then Conn.Chunks (Conn.Head).Pos >= Conn.Chunks (Conn.Head).Len
      loop
         Conn.Head := Conn.Head mod Max_Output_Chunks + 1;
         Conn.Chunk_Count := Conn.Chunk_Count - 1;
      end loop;

      --  A drained output with a pending close becomes a real close.
      if Conn.Chunk_Count = 0 and then Conn.Pending_Close then
         Conn.Closed := True;
         Conn.Pending_Close := False;
      end if;

      if Conn.Chunk_Count > 0 then
         declare
            C : Out_Chunk renames Conn.Chunks (Conn.Head);
         begin
            if Now >= C.Release_At then
               declare
                  Avail : constant Natural := C.Len - C.Pos;
                  Count : constant Natural :=
                    Natural'Min
                      (Natural'Min (Into'Length, Conn.Read_Fragment), Avail);
               begin
                  if Count > 0 then
                     for I in 0 .. Count - 1 loop
                        Into (Into'First + I) := C.Data (C.Pos + 1 + I);
                     end loop;
                     C.Pos := C.Pos + Count;
                     Last := Into'First + Count - 1;
                     Result := Conns.Received;
                     return;
                  end if;
               end;
            end if;
         end;
      end if;

      if Conn.Closed then
         Result := Conns.End_Of_Stream;
      elsif Net.Is_Expired (Conn.Deadline, Now) then
         Result := Conns.Read_Timed_Out;
      else
         --  Nothing available and the double never blocks: report a timeout so
         --  a read never spins returning zero bytes forever.
         Result := Conns.Read_Timed_Out;
      end if;
   end Read;

   overriding procedure Write_All
     (Conn   : in out Scripted_Connection;
      Data   : Octet_Array;
      Result : out Conns.Write_Result)
   is
   begin
      if Conn.Closed then
         Result := (Status => Conns.Write_Failed, Bytes_Written => 0);
         return;
      end if;
      if Conn.Cancelled then
         Result := (Status => Conns.Write_Cancelled, Bytes_Written => 0);
         return;
      end if;
      if Net.Is_Expired (Conn.Deadline, Conn.Now) then
         Result := (Status => Conns.Write_Timed_Out, Bytes_Written => 0);
         return;
      end if;

      declare
         Room : constant Natural :=
           (if Conn.Accept_Budget = Natural'Last then Data'Length
            else Natural'Min (Data'Length, Conn.Accept_Budget - Conn.Accepted));
      begin
         if Room > 0 then
            Feed_Input (Conn, Data (Data'First .. Data'First + Room - 1));
            Conn.Accepted := Conn.Accepted + Room;
            Pump (Conn);
         end if;

         if Room = Data'Length then
            Result := (Status => Conns.Fully_Written, Bytes_Written => Data'Length);
         else
            Result := (Status => Conns.Write_Failed, Bytes_Written => Room);
         end if;
      end;
   end Write_All;

   overriding procedure Close (Conn : in out Scripted_Connection) is
   begin
      Conn.Closed := True;
   end Close;

   ---------------------------------------------------------------------------
   --  Accessors
   ---------------------------------------------------------------------------

   function Is_Tls_Active (Conn : Scripted_Connection) return Boolean is
     (Conn.Tls_Active);

   function Is_Closed (Conn : Scripted_Connection) return Boolean is
     (Conn.Closed);

   function Data_Body (Conn : Scripted_Connection) return String is
     (As_String (Conn.Body_Buf (1 .. Conn.Body_Len)));

   function Auth_Response_Count (Conn : Scripted_Connection) return Natural is
     (Conn.Auth_Count);

   function Auth_Response
     (Conn : Scripted_Connection; Index : Positive) return String is
     (Auth_Text.To_String (Conn.Auth (Index)));

   function Bdat_Payload (Conn : Scripted_Connection) return String is
     (As_String (Conn.Bdat_Buf (1 .. Conn.Bdat_Len)));

   function Transaction_Count (Conn : Scripted_Connection) return Natural is
     (Conn.Txn_Count);

   function Steps_Remaining (Conn : Scripted_Connection) return Natural is
     (if Conn.Next_Step > Conn.Steps.Count then 0
      else Conn.Steps.Count - Conn.Next_Step + 1);

   function Saw_Unexpected (Conn : Scripted_Connection) return Boolean is
     (Conn.Unexpected);

end Scripted_Servers;
