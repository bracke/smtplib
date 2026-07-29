--  Smtplib.Protocol.Data -- the DATA transformer (section 33).
--
--  This is the correctness-critical, independently testable component that turns
--  a raw message body into the exact on-wire DATA payload. It is a bounded
--  streaming transformer: raw octets go in through Feed, transformed octets go
--  straight out to an Octet_Sink, and Finish emits the terminator. It never
--  buffers the whole message; only a few octets of carry state cross a Feed
--  call, so feeding the same input as one slice, byte by byte, or split at ANY
--  offset yields byte-identical output.
--
--  It performs three transformations:
--
--  1. Dot transparency. Any line beginning with '.' gets an extra leading '.'
--     (".foo" -> "..foo"; a line that is exactly "." -> ".."), so the message
--     can never be mistaken for the end-of-data marker. "At start of line" is
--     carried across buffer boundaries, so a '.' that is the first octet of the
--     next chunk is stuffed correctly.
--
--  2. CRLF canonicalization (Canonicalize mode). A bare CR or bare LF becomes a
--     CRLF; an existing CRLF stays one CRLF; a CR ending one chunk and an LF
--     starting the next collapse to a single CRLF. The Assume_Crlf mode passes
--     octets through unchanged (still dot-stuffing), for input already known to
--     use CRLF line endings.
--
--  3. The terminator. After the body, the payload ends with CRLF "." CRLF: if
--     the body did not end in CRLF one is added first. An empty message becomes
--     a single "." line (".CRLF"): the captured, dot-unstuffed body of an empty
--     message is empty, so an empty input round-trips to an empty message.
--
--  The pure per-octet core (Transform_Byte over Dot_State) is written in
--  SPARK_Mode and carries the dot-transparency contract; the sink-driving Feed
--  and Finish are ordinary code. Progress is reported for cancellation
--  checkpoints, and a sink write failure is reported cleanly (Ok False) without
--  corrupting or looping.
--
--  Task-safety: a Transformer is an exclusive-owner value; one is used by one
--  task at a time.

package Smtplib.Protocol.Data is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Modes and progress
   ---------------------------------------------------------------------------

   --  How line endings in the input are treated.
   type Line_Ending_Mode is
     (Canonicalize,   --  convert bare CR and bare LF to CRLF
      Assume_Crlf);   --  input already uses CRLF; pass octets through unchanged

   --  The transformer's progress through the body and terminator (section 33).
   --  The session-level milestones (DATA accepted, final reply) live in the
   --  session; the transformer owns only the body and terminator progress.
   type Data_Progress is
     (Not_Started,            --  no octet has been fed yet
      In_Body,                --  body octets are being transformed
      Terminator_Begun,       --  Finish has started emitting the terminator
      Terminator_Completed);  --  the full "CRLF.CRLF" terminator was emitted

   ---------------------------------------------------------------------------
   --  The pure per-octet core (SPARK, invariant SER-003 dot transparency)
   ---------------------------------------------------------------------------

   --  The '.' octet, exposed so tests can name it in the dot-stuffing contract.
   Dot_Octet : constant Smtplib.Octet := Character'Pos ('.');

   --  The carry state that crosses a buffer boundary: whether the next output
   --  octet starts a line (so a leading '.' must be stuffed), whether a CR is
   --  being held pending its partner (Canonicalize mode), and whether any body
   --  output has been produced (so Finish can distinguish an empty message).
   type Dot_State is record
      At_Line_Start : Boolean := True;
      Pending_CR    : Boolean := False;
      Any_Body      : Boolean := False;
   end record;

   subtype Out_Length is Natural range 0 .. 4;

   --  The output of transforming one input octet: up to four octets (a deferred
   --  CRLF plus a stuffed dot plus the octet itself, in the worst case).
   type Step_Result is record
      Count : Out_Length := 0;
      Data  : Smtplib.Octet_Array (1 .. 4) := [others => 0];
   end record;

   --  Transform one input octet, advancing the carry state and producing the
   --  octets to emit. Pure and deterministic: no I/O, no globals. This is the
   --  dot-transparency and CRLF-canonicalization core (invariant SER-003).
   --  @param State The carry state, advanced in place.
   --  @param Mode The line-ending mode.
   --  @param B The input octet.
   --  @param Result The octets to emit for B (Result.Data (1 .. Result.Count)).
   procedure Transform_Byte
     (State  : in out Dot_State;
      Mode   : Line_Ending_Mode;
      B      : Smtplib.Octet;
      Result : out Step_Result)
     with SPARK_Mode => On,
          Post =>
            --  A line-leading dot is always stuffed to two dots.
            (if State'Old.At_Line_Start and then not State'Old.Pending_CR
                and then B = Dot_Octet
             then Result.Count >= 2
                  and then Result.Data (Result.Count - 1) = Dot_Octet
                  and then Result.Data (Result.Count) = Dot_Octet);

   ---------------------------------------------------------------------------
   --  The streaming transformer
   ---------------------------------------------------------------------------

   --  The bounded streaming transformer state.
   type Transformer is private;

   --  A fresh transformer in the given mode.
   --  @param Mode How to treat input line endings.
   --  @return A transformer in progress Not_Started.
   function Init (Mode : Line_Ending_Mode := Canonicalize) return Transformer;

   --  The transformer's progress.
   function Progress (T : Transformer) return Data_Progress;

   --  Whether the transformer has failed on a sink write.
   function Has_Failed (T : Transformer) return Boolean;

   --  Whether the transformer has been cancelled.
   function Is_Cancelled (T : Transformer) return Boolean;

   --  Feed a slice of raw message octets, emitting the transformed octets to
   --  Sink in order. Ok is True only if every emitted octet was accepted; on a
   --  sink failure the transformer is marked failed and stops. A cancelled or
   --  already-failed transformer produces no output and reports Ok False.
   --  @param T The transformer, advanced in place.
   --  @param Input The raw message octets (any slice of the whole body).
   --  @param Sink The destination for transformed octets.
   --  @param Ok True when all emitted octets were accepted.
   procedure Feed
     (T     : in out Transformer;
      Input : Smtplib.Octet_Array;
      Sink  : in out Smtplib.Protocol.Octet_Sink'Class;
      Ok    : out Boolean)
     with Pre => Progress (T) in Not_Started | In_Body;

   --  Finish the body: flush any held CR, ensure the body ends in CRLF, then
   --  emit the terminator so the payload ends with CRLF "." CRLF. An empty
   --  message emits just ".CRLF". Ok reports whether every terminator octet was
   --  accepted by the sink.
   --  @param T The transformer, advanced in place.
   --  @param Sink The destination for the terminator octets.
   --  @param Ok True when the whole terminator was accepted.
   procedure Finish
     (T    : in out Transformer;
      Sink : in out Smtplib.Protocol.Octet_Sink'Class;
      Ok   : out Boolean)
     with Pre => Progress (T) in Not_Started | In_Body;

   --  Cancel the transformer at any progress checkpoint. Subsequent Feed and
   --  Finish calls produce no output and report Ok False.
   --  @param T The transformer, cancelled in place.
   procedure Cancel (T : in out Transformer);

   ---------------------------------------------------------------------------
   --  One-shot helper (for tests and whole-in-memory bodies)
   ---------------------------------------------------------------------------

   --  Transform a whole message body in one call: Feed (Input) then Finish. The
   --  wire output ends with CRLF "." CRLF (or is exactly ".CRLF" for empty
   --  Input). Ok reports overall success.
   --  @param Input The whole raw message body.
   --  @param Sink The destination for the transformed payload.
   --  @param Mode How to treat input line endings.
   --  @param Ok True when the whole payload was accepted by the sink.
   procedure Transform
     (Input : Smtplib.Octet_Array;
      Sink  : in out Smtplib.Protocol.Octet_Sink'Class;
      Mode  : Line_Ending_Mode := Canonicalize;
      Ok    : out Boolean);

private

   type Transformer is record
      Mode      : Line_Ending_Mode := Canonicalize;
      Line      : Dot_State := (others => <>);
      Prog      : Data_Progress := Not_Started;
      Failed    : Boolean := False;
      Cancelled : Boolean := False;
   end record;

   function Init (Mode : Line_Ending_Mode := Canonicalize) return Transformer is
     (Mode => Mode, Line => (others => <>), Prog => Not_Started,
      Failed => False, Cancelled => False);

   function Progress (T : Transformer) return Data_Progress is (T.Prog);
   function Has_Failed (T : Transformer) return Boolean is (T.Failed);
   function Is_Cancelled (T : Transformer) return Boolean is (T.Cancelled);

end Smtplib.Protocol.Data;
