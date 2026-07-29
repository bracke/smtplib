--  Smtplib.Protocol.Data -- body: dot transparency, CRLF canonicalization,
--  terminator emission.

package body Smtplib.Protocol.Data is

   CR : constant Smtplib.Octet := 13;
   LF : constant Smtplib.Octet := 10;

   ---------------------------------------------------------------------------
   --  The pure per-octet core
   ---------------------------------------------------------------------------

   procedure Transform_Byte
     (State  : in out Dot_State;
      Mode   : Line_Ending_Mode;
      B      : Smtplib.Octet;
      Result : out Step_Result)
   is
      N    : Out_Length := 0;
      Data : Smtplib.Octet_Array (1 .. 4) := [others => 0];
   begin
      if Mode = Canonicalize then
         if State.Pending_CR then
            if B = LF then
               --  An original CRLF: emit one CRLF and swallow the LF.
               Data (1) := CR;
               Data (2) := LF;
               N := 2;
               State.Pending_CR := False;
               State.At_Line_Start := True;
               State.Any_Body := True;
               Result := (Count => N, Data => Data);
               return;
            else
               --  A bare CR: canonicalize it to CRLF, then process B below.
               Data (1) := CR;
               Data (2) := LF;
               N := 2;
               State.Pending_CR := False;
               State.At_Line_Start := True;
               State.Any_Body := True;
            end if;
         end if;

         --  Process B with no CR pending.
         if B = CR then
            State.Pending_CR := True;
         elsif B = LF then
            Data (N + 1) := CR;
            Data (N + 2) := LF;
            N := N + 2;
            State.At_Line_Start := True;
            State.Any_Body := True;
         else
            if State.At_Line_Start and then B = Dot_Octet then
               Data (N + 1) := Dot_Octet;
               N := N + 1;
            end if;
            Data (N + 1) := B;
            N := N + 1;
            State.At_Line_Start := False;
            State.Any_Body := True;
         end if;
      else
         --  Assume_Crlf: pass octets through unchanged, still dot-stuffing a
         --  line-leading '.'; a line boundary is an LF (the LF of a CRLF).
         if State.At_Line_Start and then B = Dot_Octet then
            Data (N + 1) := Dot_Octet;
            N := N + 1;
         end if;
         Data (N + 1) := B;
         N := N + 1;
         State.Any_Body := True;
         State.At_Line_Start := (B = LF);
      end if;

      Result := (Count => N, Data => Data);
   end Transform_Byte;

   ---------------------------------------------------------------------------
   --  Streaming Feed
   ---------------------------------------------------------------------------

   procedure Feed
     (T     : in out Transformer;
      Input : Smtplib.Octet_Array;
      Sink  : in out Smtplib.Protocol.Octet_Sink'Class;
      Ok    : out Boolean)
   is
      Res : Step_Result;
   begin
      Ok := True;
      if T.Cancelled or else T.Failed then
         Ok := False;
         return;
      end if;
      if T.Prog = Not_Started then
         T.Prog := In_Body;
      end if;
      for I in Input'Range loop
         Transform_Byte (T.Line, T.Mode, Input (I), Res);
         if Res.Count > 0 then
            Sink.Put (Res.Data (1 .. Res.Count), Ok);
            if not Ok then
               T.Failed := True;
               return;
            end if;
         end if;
      end loop;
   end Feed;

   ---------------------------------------------------------------------------
   --  Finish (terminator)
   ---------------------------------------------------------------------------

   procedure Finish
     (T    : in out Transformer;
      Sink : in out Smtplib.Protocol.Octet_Sink'Class;
      Ok   : out Boolean)
   is
   begin
      Ok := True;
      if T.Cancelled or else T.Failed then
         Ok := False;
         return;
      end if;
      T.Prog := Terminator_Begun;

      --  Flush a CR held at the very end of the body (Canonicalize mode).
      if T.Line.Pending_CR then
         Sink.Put ([CR, LF], Ok);
         if not Ok then
            T.Failed := True;
            return;
         end if;
         T.Line.Pending_CR := False;
         T.Line.At_Line_Start := True;
         T.Line.Any_Body := True;
      end if;

      if not T.Line.Any_Body then
         --  Empty message: a single "." line.
         Sink.Put ([Dot_Octet, CR, LF], Ok);
      else
         --  Ensure the body ends in CRLF before the terminating dot line.
         if not T.Line.At_Line_Start then
            Sink.Put ([CR, LF], Ok);
            if not Ok then
               T.Failed := True;
               return;
            end if;
            T.Line.At_Line_Start := True;
         end if;
         Sink.Put ([Dot_Octet, CR, LF], Ok);
      end if;

      if not Ok then
         T.Failed := True;
         return;
      end if;
      T.Prog := Terminator_Completed;
   end Finish;

   ---------------------------------------------------------------------------
   --  Cancellation and one-shot
   ---------------------------------------------------------------------------

   procedure Cancel (T : in out Transformer) is
   begin
      T.Cancelled := True;
   end Cancel;

   procedure Transform
     (Input : Smtplib.Octet_Array;
      Sink  : in out Smtplib.Protocol.Octet_Sink'Class;
      Mode  : Line_Ending_Mode := Canonicalize;
      Ok    : out Boolean)
   is
      T : Transformer := Init (Mode);
   begin
      Feed (T, Input, Sink, Ok);
      if Ok then
         Finish (T, Sink, Ok);
      end if;
   end Transform;

end Smtplib.Protocol.Data;
