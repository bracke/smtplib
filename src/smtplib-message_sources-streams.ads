--  Smtplib.Message_Sources.Streams -- a content source over a caller-supplied
--  Ada stream (section 20).
--
--  Reads octets from an Ada.Streams.Root_Stream_Type'Class the caller owns. A
--  general stream is not rewindable, so the source is Single_Use with unknown
--  size and volatile content. Any exception the stream raises is caught at this
--  boundary and translated into a Read_Failed; it never escapes the source.
--
--  Ada.Streams (the root stream abstraction) is not host file I/O and is a
--  standard, portable dependency, so it is permitted in the general core. Actual
--  file I/O (Stream_IO, Directories) is isolated in the Files child.
with Ada.Streams;

package Smtplib.Message_Sources.Streams is

   pragma Preelaborate;

   --  A Single_Use content source that reads from a caller-owned Ada stream.
   type Stream_Source
     (Stream : not null access Ada.Streams.Root_Stream_Type'Class) is
     limited new Content_Source with private;

   overriding function Capabilities
     (Src : Stream_Source) return Source_Capabilities;
   overriding procedure Open
     (Src     : in out Stream_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome);
   overriding procedure Read
     (Src    : in out Stream_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome);
   overriding procedure Close (Src : in out Stream_Source);
   overriding function Last_Error
     (Src : Stream_Source) return Smtplib.Errors.Error;

private

   type Stream_Source
     (Stream : not null access Ada.Streams.Root_Stream_Type'Class) is
     limited new Content_Source with record
      Ever_Opened : Boolean := False;
      Opened      : Boolean := False;
      Ended       : Boolean := False;
      Failed      : Boolean := False;
   end record;

end Smtplib.Message_Sources.Streams;
