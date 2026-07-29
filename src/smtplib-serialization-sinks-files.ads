--  Smtplib.Serialization.Sinks.Files -- the file-backed octet sink.
--
--  This is the only serialization unit permitted to perform host file I/O: all
--  of Ada.Streams.Stream_IO is isolated here, exactly as the file content source
--  isolates it on the reading side and the network backend isolates GNAT.Sockets.
--  The core boundary audit in tools/check_smtplib forbids that with-clause
--  everywhere in src/ except this file-sink unit and the file source. Nothing
--  about a filesystem escapes into the streaming serializer, which only ever sees
--  an ordered Octet_Sink.
--
--  A file sink writes the serialized message straight to a file on disk. Create
--  opens (or truncates) the file; Put appends octets; Close flushes and releases
--  the handle. A failed open leaves the sink invalid and every Put reports Ok
--  False. Close is idempotent.
private with Ada.Streams.Stream_IO;
with Smtplib.Protocol;

package Smtplib.Serialization.Sinks.Files is

   --  Not Preelaborate: Ada.Streams.Stream_IO is not preelaborable, so the
   --  impurity is confined to this single unit.

   --  A sink that writes octets to a file. Limited: one logical owner.
   type File_Sink is limited new Smtplib.Protocol.Octet_Sink with private;

   --  Open Path for writing, truncating any existing content. On failure the
   --  sink is left invalid (Is_Valid False) and Put reports Ok False.
   --  @param Sink The sink to open.
   --  @param Path The filesystem path to write.
   procedure Create (Sink : in out File_Sink; Path : String);

   --  Whether the file was opened successfully and is still writable.
   --  @param Sink The sink to inspect.
   --  @return True when writes go to the open file.
   function Is_Valid (Sink : File_Sink) return Boolean;

   overriding procedure Put
     (Sink : in out File_Sink;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean);

   --  Flush and close the file. Idempotent: a second Close is a safe no-op.
   --  @param Sink The sink to close.
   procedure Close (Sink : in out File_Sink);

   --  The number of octets written to the file so far.
   function Count (Sink : File_Sink) return Smtplib.Octet_Count;

private

   type File_Sink is limited new Smtplib.Protocol.Octet_Sink with record
      Handle  : Ada.Streams.Stream_IO.File_Type;
      Is_Open : Boolean := False;
      Total   : Smtplib.Octet_Count := 0;
   end record;

end Smtplib.Serialization.Sinks.Files;
