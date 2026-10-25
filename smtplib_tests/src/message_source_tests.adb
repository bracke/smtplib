with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Ada.Directories;
with Ada.Streams;
with Ada.Streams.Stream_IO;

with Smtplib;
with Smtplib.Errors;
with Smtplib.Unsafe;
with Smtplib.Protocol.Data;

with Smtplib.Message_Sources;
with Smtplib.Message_Sources.Memory;
with Smtplib.Message_Sources.Callbacks;
with Smtplib.Message_Sources.Files;
with Smtplib.Message_Sources.Serialized;

with Protocol_Support;

package body Message_Source_Tests is

   use Smtplib;
   package MS renames Smtplib.Message_Sources;
   package Mem renames Smtplib.Message_Sources.Memory;
   package CB renames Smtplib.Message_Sources.Callbacks;
   package FS renames Smtplib.Message_Sources.Files;
   package Ser renames Smtplib.Message_Sources.Serialized;
   package Data renames Smtplib.Protocol.Data;
   package PS renames Protocol_Support;
   package Stream_IO renames Ada.Streams.Stream_IO;

   use type MS.Read_Outcome;
   use type MS.Open_Outcome;
   use type MS.Content_Stability;
   use type Ser.Validation_Outcome;
   use type Ser.Line_Ending_State;
   use type Ser.Header_Charset;
   use type Ser.Body_Transport;
   use type Smtplib.Errors.Error_Domain;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   Gen_Dir : constant String := "tests/generated";

   ---------------------------------------------------------------------------
   --  Drain: open a source and read it to exhaustion through a small buffer,
   --  proving the read loop always terminates (SRC-002) and returning the bytes.
   ---------------------------------------------------------------------------

   function Drain
     (Src      : in out MS.Content_Source'Class;
      Buf_Size : Positive := 7) return String
   is
      Ctx    : MS.Operation_Context;
      Open_R : MS.Open_Outcome;
      Chunk  : Octet_Array (1 .. Buf_Size);
      Last   : Natural;
      St     : MS.Read_Outcome;
      Acc    : String (1 .. 100_000);
      N      : Natural := 0;
      Guard  : Natural := 0;
   begin
      Src.Open (Ctx, Open_R);
      Assert (Open_R = MS.Opened, "drain: open succeeds");
      loop
         Guard := Guard + 1;
         Assert (Guard < 1_000_000,
                 "SRC-002: bounded read loop must terminate");
         Src.Read (Chunk, Last, St);
         exit when St /= MS.Data_Available;
         Assert (Last >= Chunk'First,
                 "SRC-002: Data_Available yields >= 1 octet");
         for I in Chunk'First .. Last loop
            N := N + 1;
            Acc (N) := Character'Val (Natural (Chunk (I)));
         end loop;
      end loop;
      Assert (St = MS.End_Of_Data, "drain ends with End_Of_Data");
      Src.Close;
      return Acc (1 .. N);
   end Drain;

   --  Write Content to Path as exact bytes (Stream_IO, no text translation).
   procedure Write_File (Path, Content : String) is
      use Ada.Streams;
      F   : Stream_IO.File_Type;
      Buf : Stream_Element_Array (1 .. Content'Length);
   begin
      for I in Content'Range loop
         Buf (Stream_Element_Offset (I - Content'First + 1)) :=
           Stream_Element (Character'Pos (Content (I)));
      end loop;
      Stream_IO.Create (F, Stream_IO.Out_File, Path, Form => "shared=no");
      Stream_IO.Write (F, Buf);
      Stream_IO.Close (F);
   end Write_File;

   --  Replace Path's contents without opening it twice in-process: write a temp
   --  file, unlink the original, then rename the temp over it. This lets a test
   --  mutate a file while a file source still holds the original open.
   procedure Replace_File (Path, Content : String) is
      Tmp : constant String := Path & ".tmp";
   begin
      Write_File (Tmp, Content);
      if Ada.Directories.Exists (Path) then
         Ada.Directories.Delete_File (Path);
      end if;
      Ada.Directories.Rename (Tmp, Path);
   end Replace_File;

   ---------------------------------------------------------------------------
   --  SRC-MEM-001 / SRC-MEM-002: memory source -- exact size, no zero-byte,
   --  random-access re-read identical.
   ---------------------------------------------------------------------------

   procedure Test_Memory (T : in out Fixture) is
      pragma Unreferenced (T);
      Payload : constant String := "Hello, streaming world!";
      Buf     : aliased constant Octet_Array := PS.Bytes (Payload);
      Src     : Mem.Memory_Source (Buf'Access);
      Caps    : constant MS.Source_Capabilities := Src.Capabilities;
   begin
      Assert (Caps.Repeatability = Random_Access, "memory is random-access");
      Assert (Caps.Size.Determinacy = Exact
              and then Caps.Size.Value = Octet_Count (Payload'Length),
              "memory declares exact size");
      Assert (Caps.Stability = MS.Stable, "memory is stable");
      Assert (MS.Is_Seekable (Src), "memory is seekable");

      Assert (Drain (Src) = Payload, "memory delivers the exact bytes");
      --  SRC-MEM-002: reopen and re-read yields identical bytes.
      Assert (Drain (Src, 3) = Payload, "random-access re-read is identical");
   end Test_Memory;

   ---------------------------------------------------------------------------
   --  SRC-TEXT-001: UTF-8 text source validates its input.
   ---------------------------------------------------------------------------

   procedure Test_Text_Utf8 (T : in out Fixture) is
      pragma Unreferenced (T);
      Good  : aliased constant String := "caf" & Character'Val (16#C3#)
                                         & Character'Val (16#A9#);  --  "café"
      Bad   : aliased constant String := "x" & Character'Val (16#C3#)
                                         & "y";                     --  bad UTF-8
      GS     : Mem.Text_Source (Good'Access);
      BS     : Mem.Text_Source (Bad'Access);
      Ctx    : MS.Operation_Context;
      Open_R : MS.Open_Outcome;
   begin
      Assert (Mem.Is_Valid_Utf8 (Good), "valid UTF-8 accepted");
      Assert (not Mem.Is_Valid_Utf8 (Bad), "invalid UTF-8 rejected");
      Assert (Drain (GS) = Good, "text source delivers the octets");

      BS.Open (Ctx, Open_R);
      Assert (Open_R = MS.Open_Failed, "invalid UTF-8 text fails to open");
   end Test_Text_Utf8;

   ---------------------------------------------------------------------------
   --  SRC-EMPTY-001: empty source -- immediate end-of-stream, exact 0.
   ---------------------------------------------------------------------------

   procedure Test_Empty (T : in out Fixture) is
      pragma Unreferenced (T);
      Src    : Mem.Empty_Source := Mem.Make_Empty;
      Caps   : constant MS.Source_Capabilities := Src.Capabilities;
      Ctx    : MS.Operation_Context;
      Open_R : MS.Open_Outcome;
      Chunk  : Octet_Array (1 .. 8);
      Last   : Natural;
      St     : MS.Read_Outcome;
   begin
      Assert (Caps.Size.Determinacy = Exact and then Caps.Size.Value = 0,
              "empty source is exact 0");
      Src.Open (Ctx, Open_R);
      Assert (Open_R = MS.Opened, "empty opens");
      Src.Read (Chunk, Last, St);
      Assert (St = MS.End_Of_Data, "empty read is immediately End_Of_Data");
      Assert (Last = Chunk'First - 1, "empty read delivers no octets");
      Assert (Drain (Src) = "", "empty drains to nothing");
   end Test_Empty;

   ---------------------------------------------------------------------------
   --  Callback provider doubles.
   ---------------------------------------------------------------------------

   type Buffer_Provider is new CB.Content_Provider with record
      Buf : access constant Octet_Array;
      Pos : Natural := 0;
   end record;

   overriding procedure Fill
     (Provider : in out Buffer_Provider;
      Into     : out Octet_Array;
      Last     : out Natural;
      Finished : out Boolean)
   is
      Remaining : constant Natural := Provider.Buf'Length - Provider.Pos;
      Count     : Natural;
   begin
      Into := [others => 0];
      if Remaining = 0 then
         Last     := Into'First - 1;
         Finished := True;
         return;
      end if;
      Count := Natural'Min (Remaining, Into'Length);
      for I in 0 .. Count - 1 loop
         Into (Into'First + I) := Provider.Buf (Provider.Buf'First + Provider.Pos + I);
      end loop;
      Provider.Pos := Provider.Pos + Count;
      Last     := Into'First + Count - 1;
      Finished := Provider.Pos = Provider.Buf'Length;
   end Fill;

   --  A provider that never makes progress and never finishes.
   type Stalling_Provider is new CB.Content_Provider with null record;

   overriding procedure Fill
     (Provider : in out Stalling_Provider;
      Into     : out Octet_Array;
      Last     : out Natural;
      Finished : out Boolean)
   is
      pragma Unreferenced (Provider);
   begin
      Into     := [others => 0];
      Last     := Into'First - 1;  --  zero octets ...
      Finished := False;           --  ... and not finished (a fault)
   end Fill;

   --  A provider that raises inside Fill.
   type Raising_Provider is new CB.Content_Provider with null record;

   overriding procedure Fill
     (Provider : in out Raising_Provider;
      Into     : out Octet_Array;
      Last     : out Natural;
      Finished : out Boolean)
   is
      pragma Unreferenced (Provider, Into, Last, Finished);
   begin
      raise Constraint_Error with "provider blew up";
   end Fill;

   ---------------------------------------------------------------------------
   --  SRC-CB-002: callback source delivers provider octets; capabilities stable.
   ---------------------------------------------------------------------------

   procedure Test_Callback (T : in out Fixture) is
      pragma Unreferenced (T);
      Payload  : constant String := "callback payload over several reads";
      Buf      : aliased constant Octet_Array := PS.Bytes (Payload);
      Provider : aliased Buffer_Provider := (Buf => Buf'Unchecked_Access, Pos => 0);
      Src      : CB.Callback_Source (Provider'Unchecked_Access);
   begin
      Assert (MS.Repeatability (Src) = Single_Use, "callback is single-use");
      Assert (Drain (Src, 5) = Payload, "callback delivers provider octets");
   end Test_Callback;

   ---------------------------------------------------------------------------
   --  SRC-CB-003: a provider exception becomes a Read_Failed; none escapes.
   ---------------------------------------------------------------------------

   procedure Test_Callback_Exception (T : in out Fixture) is
      pragma Unreferenced (T);
      Provider : aliased Raising_Provider;
      Src      : CB.Callback_Source (Provider'Unchecked_Access);
      Ctx      : MS.Operation_Context;
      Open_R   : MS.Open_Outcome;
      Chunk    : Octet_Array (1 .. 8);
      Last     : Natural;
      St       : MS.Read_Outcome;
   begin
      Src.Open (Ctx, Open_R);
      Assert (Open_R = MS.Opened, "callback opens");
      --  The provider raises; the adapter must translate, not propagate.
      Src.Read (Chunk, Last, St);
      Assert (St = MS.Read_Failed,
              "provider exception translated to Read_Failed");
      Assert (Smtplib.Errors.Domain (Src.Last_Error)
              = Smtplib.Errors.Callback_Domain,
              "failure carries the Callback_Domain error");
   exception
      when others =>
         Assert (False, "no provider exception may escape the source");
   end Test_Callback_Exception;

   ---------------------------------------------------------------------------
   --  SRC-SINGLE-001: a single-use source rejects a second open.
   ---------------------------------------------------------------------------

   procedure Test_Single_Use (T : in out Fixture) is
      pragma Unreferenced (T);
      Buf      : aliased constant Octet_Array := PS.Bytes ("once");
      Provider : aliased Buffer_Provider := (Buf => Buf'Unchecked_Access, Pos => 0);
      Src      : CB.Callback_Source (Provider'Unchecked_Access);
      Ctx      : MS.Operation_Context;
      Open_R   : MS.Open_Outcome;
   begin
      Src.Open (Ctx, Open_R);
      Assert (Open_R = MS.Opened, "first open succeeds");
      Src.Close;
      Src.Open (Ctx, Open_R);
      Assert (Open_R = MS.Already_Consumed,
              "single-use source rejects a second open");
   end Test_Single_Use;

   ---------------------------------------------------------------------------
   --  SRC-NOZERO-001: a stalling provider returns a failure, not an endless
   --  run of successful zero-byte reads.
   ---------------------------------------------------------------------------

   procedure Test_No_Endless_Zero (T : in out Fixture) is
      pragma Unreferenced (T);
      Provider : aliased Stalling_Provider;
      Src      : CB.Callback_Source (Provider'Unchecked_Access);
      Ctx      : MS.Operation_Context;
      Open_R   : MS.Open_Outcome;
      Chunk    : Octet_Array (1 .. 8);
      Last     : Natural;
      St       : MS.Read_Outcome;
      Guard    : Natural := 0;
   begin
      Src.Open (Ctx, Open_R);
      Assert (Open_R = MS.Opened, "stalling source opens");
      loop
         Guard := Guard + 1;
         Assert (Guard < 1000, "SRC-002: no endless zero-byte reads");
         Src.Read (Chunk, Last, St);
         exit when St /= MS.Data_Available;
      end loop;
      Assert (St = MS.Read_Failed,
              "no-progress provider surfaces as Read_Failed");
   end Test_No_Endless_Zero;

   ---------------------------------------------------------------------------
   --  SRC-FILE-001: file source round-trips a fixture file + idempotent close.
   ---------------------------------------------------------------------------

   procedure Test_File_Roundtrip (T : in out Fixture) is
      pragma Unreferenced (T);
      Path    : constant String := Gen_Dir & "/src_file_roundtrip.txt";
      Content : constant String := "line one" & CRLF & "line two" & CRLF;
      Src     : FS.File_Source;
      Caps    : MS.Source_Capabilities;
   begin
      Ada.Directories.Create_Path (Gen_Dir);
      Write_File (Path, Content);

      FS.Create (Src, Path, FS.Best_Effort);
      Assert (FS.Is_Valid (Src), "file source is valid over an existing file");
      Caps := Src.Capabilities;
      Assert (Caps.Repeatability = Reopenable, "file is reopenable");
      Assert (Caps.Size.Determinacy = Exact
              and then Caps.Size.Value = Octet_Count (Content'Length),
              "file declares exact size from metadata");

      Assert (Drain (Src) = Content, "file round-trips its content");
      --  Reopenable: a second drain matches.
      Assert (Drain (Src, 4) = Content, "file reopens and re-reads identically");

      --  Idempotent close: two closes never fail.
      Src.Close;
      Src.Close;
   end Test_File_Roundtrip;

   ---------------------------------------------------------------------------
   --  SRC-FILE-002: Verify_Metadata detects a file changed after open.
   ---------------------------------------------------------------------------

   procedure Test_File_Verify_Metadata (T : in out Fixture) is
      pragma Unreferenced (T);
      Path   : constant String := Gen_Dir & "/src_file_meta.txt";
      Src    : FS.File_Source;
      Ctx    : MS.Operation_Context;
      Open_R : MS.Open_Outcome;
      Chunk  : Octet_Array (1 .. 4);
      Last   : Natural;
      St     : MS.Read_Outcome;
   begin
      Ada.Directories.Create_Path (Gen_Dir);
      Write_File (Path, "original");

      FS.Create (Src, Path, FS.Verify_Metadata);
      Src.Open (Ctx, Open_R);
      Assert (Open_R = MS.Opened, "verify-metadata source opens");

      --  Change the file's size out from under the open source.
      Replace_File (Path, "original content, now much longer than before");

      Src.Read (Chunk, Last, St);
      Assert (St = MS.Read_Failed,
              "Verify_Metadata detects the changed file");
      Assert (Smtplib.Errors.Message_Key (Src.Last_Error)
              = "smtplib.content-source.content-changed",
              "failure is a content-changed error");
      Src.Close;
   end Test_File_Verify_Metadata;

   ---------------------------------------------------------------------------
   --  SRC-SER-001: serialized-message source -- the four validation modes.
   ---------------------------------------------------------------------------

   procedure Test_Serialized_Modes (T : in out Fixture) is
      pragma Unreferenced (T);
      Valid_Msg  : constant String :=
        "Subject: Hi" & CRLF & "From: a@b" & CRLF & CRLF & "Body text" & CRLF;
      Headerless : constant String := "just a plain blob, no header block";

      VBuf : aliased constant Octet_Array := PS.Bytes (Valid_Msg);
      HBuf : aliased constant Octet_Array := PS.Bytes (Headerless);

      Ctx    : MS.Operation_Context;
      Result : Ser.Validation_Outcome;
   begin
      --  Full: accepts a well-formed message.
      declare
         Src : aliased Mem.Memory_Source (VBuf'Access);
         Msg : Ser.Serialized_Message (Src'Access);
      begin
         Ser.Build (Msg, Ser.Full, Ctx, Result => Result);
         Assert (Result = Ser.Accepted and then Ser.Is_Valid (Msg),
                 "Full accepts a well-formed message");
         Assert (Ser.Line_Endings_Of (Msg) = Ser.Crlf_Canonical,
                 "CRLF message classified canonical");
      end;

      --  Full: rejects a header-less blob.
      declare
         Src : aliased Mem.Memory_Source (HBuf'Access);
         Msg : Ser.Serialized_Message (Src'Access);
      begin
         Ser.Build (Msg, Ser.Full, Ctx, Result => Result);
         Assert (Result = Ser.Rejected and then not Ser.Is_Valid (Msg),
                 "Full rejects a header-less blob");
      end;

      --  Header_Block: accepts the header block of the valid message.
      declare
         Src : aliased Mem.Memory_Source (VBuf'Access);
         Msg : Ser.Serialized_Message (Src'Access);
      begin
         Ser.Build (Msg, Ser.Header_Block, Ctx, Result => Result);
         Assert (Result = Ser.Accepted, "Header_Block accepts a valid header block");
      end;

      --  Line_Endings: classifies bare-LF content as needing canonicalization.
      declare
         LF_Only : aliased constant Octet_Array :=
           PS.Bytes ("a" & ASCII.LF & "b" & ASCII.LF);
         Src : aliased Mem.Memory_Source (LF_Only'Access);
         Msg : Ser.Serialized_Message (Src'Access);
      begin
         Ser.Build (Msg, Ser.Line_Endings, Ctx, Result => Result);
         Assert (Result = Ser.Accepted, "Line_Endings accepts (classifies only)");
         Assert (Ser.Line_Endings_Of (Msg) = Ser.Needs_Canonicalization,
                 "bare LF classified as needs-canonicalization");
      end;

      --  Trust_Unsafe: accepts a header-less blob and records the unsafe choice.
      declare
         Src : aliased Mem.Memory_Source (HBuf'Access);
         Msg : Ser.Serialized_Message (Src'Access);
      begin
         Ser.Build (Msg, Ser.Trust_Unsafe, Ctx, Result => Result);
         Assert (Result = Ser.Accepted and then Ser.Is_Valid (Msg),
                 "Trust_Unsafe accepts without parsing");
         Assert (Ser.Unsafe_Choices (Msg)
                   (Smtplib.Unsafe.Trusted_Raw_Message),
                 "Trust_Unsafe records the Trusted_Raw_Message choice");
      end;
   end Test_Serialized_Modes;

   ---------------------------------------------------------------------------
   --  SRC-SER-002: serialized-message metadata + nested serialized source.
   ---------------------------------------------------------------------------

   procedure Test_Serialized_Metadata (T : in out Fixture) is
      pragma Unreferenced (T);
      Raw    : constant String :=
        "Subject: T" & CRLF & CRLF & "b" & CRLF;
      Buf    : aliased constant Octet_Array := PS.Bytes (Raw);
      Src    : aliased Mem.Memory_Source (Buf'Access);
      Msg    : aliased Ser.Serialized_Message (Src'Access);
      Ctx    : MS.Operation_Context;
      Result : Ser.Validation_Outcome;
   begin
      Ser.Build
        (Msg, Ser.Trust_Unsafe, Ctx,
         Charset => Ser.Utf8_Headers, Transport => Ser.Eight_Bit,
         Result => Result);
      Assert (Result = Ser.Accepted, "trusted build accepted");
      Assert (Ser.Charset_Of (Msg) = Ser.Utf8_Headers, "declared UTF-8 headers");
      Assert (Ser.Requires_Smtputf8 (Msg), "UTF-8 headers need SMTPUTF8");
      Assert (Ser.Transport_Of (Msg) = Ser.Eight_Bit, "declared 8bit transport");
      Assert (Ser.Size_Of (Msg).Determinacy = Exact
              and then Ser.Size_Of (Msg).Value = Octet_Count (Raw'Length),
              "size from the backing content");
      Assert (Ser.Repeatability_Of (Msg) = Random_Access,
              "repeatability from the backing content");

      --  Nested serialized source: the message used as content.
      declare
         Nested : Ser.Nested_Source (Msg'Unchecked_Access);
      begin
         Assert (Drain (Nested) = Raw, "nested serialized source yields the bytes");
      end;
   end Test_Serialized_Metadata;

   ---------------------------------------------------------------------------
   --  SRC-WIRE-001: a source composes with the DATA wire path.
   ---------------------------------------------------------------------------

   procedure Test_Wire_Composition (T : in out Fixture) is
      pragma Unreferenced (T);
      Body_Text : constant String := ".dotted" & CRLF & "line two" & CRLF;
      Buf       : aliased constant Octet_Array := PS.Bytes (Body_Text);
      Src       : Mem.Memory_Source (Buf'Access);

      --  Reference wire output: the DATA transformer over the whole body.
      Ref_Sink : PS.Capturing_Sink;
      Ref_Ok   : Boolean;

      --  Streamed output: source reads driven chunk by chunk into the DATA
      --  transformer.
      Out_Sink : PS.Capturing_Sink;
      DT       : Data.Transformer := Data.Init (Data.Canonicalize);
      Ctx      : MS.Operation_Context;
      Open_R   : MS.Open_Outcome;
      Chunk    : Octet_Array (1 .. 5);
      Last     : Natural;
      St       : MS.Read_Outcome;
      Ok       : Boolean;
   begin
      Data.Transform (Buf, Ref_Sink, Data.Canonicalize, Ref_Ok);
      Assert (Ref_Ok, "reference transform ok");

      Src.Open (Ctx, Open_R);
      Assert (Open_R = MS.Opened, "wire source opens");
      loop
         Src.Read (Chunk, Last, St);
         exit when St /= MS.Data_Available;
         Data.Feed (DT, Chunk (Chunk'First .. Last), Out_Sink, Ok);
         Assert (Ok, "feed streamed chunk to DATA transformer");
      end loop;
      Assert (St = MS.End_Of_Data, "wire source ends cleanly");
      Data.Finish (DT, Out_Sink, Ok);
      Assert (Ok, "finish DATA transformer");
      Src.Close;

      Assert (PS.Captured (Out_Sink) = PS.Captured (Ref_Sink),
              "streamed source output equals the whole-body wire output");
   end Test_Wire_Composition;

   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test (Caller.Create
        ("SRC-MEM-001/002: memory source exact size + random-access re-read",
         Test_Memory'Access));
      Suite.Add_Test (Caller.Create
        ("SRC-TEXT-001: UTF-8 text source validation", Test_Text_Utf8'Access));
      Suite.Add_Test (Caller.Create
        ("SRC-EMPTY-001: empty source immediate end, exact 0",
         Test_Empty'Access));
      Suite.Add_Test (Caller.Create
        ("SRC-CB-002: callback source delivers provider octets",
         Test_Callback'Access));
      Suite.Add_Test (Caller.Create
        ("SRC-CB-003: provider exception becomes Read_Failed, none escapes",
         Test_Callback_Exception'Access));
      Suite.Add_Test (Caller.Create
        ("SRC-SINGLE-001: single-use source rejects a second open",
         Test_Single_Use'Access));
      Suite.Add_Test (Caller.Create
        ("SRC-NOZERO-001: no endless zero-byte reads",
         Test_No_Endless_Zero'Access));
      Suite.Add_Test (Caller.Create
        ("SRC-FILE-001: file source round-trip + idempotent close",
         Test_File_Roundtrip'Access));
      Suite.Add_Test (Caller.Create
        ("SRC-FILE-002: Verify_Metadata detects a changed file",
         Test_File_Verify_Metadata'Access));
      Suite.Add_Test (Caller.Create
        ("SRC-SER-001: serialized-message four validation modes",
         Test_Serialized_Modes'Access));
      Suite.Add_Test (Caller.Create
        ("SRC-SER-002: serialized metadata + nested serialized source",
         Test_Serialized_Metadata'Access));
      Suite.Add_Test (Caller.Create
        ("SRC-WIRE-001: source composes with the DATA wire path",
         Test_Wire_Composition'Access));
   end Add_Tests;

end Message_Source_Tests;
