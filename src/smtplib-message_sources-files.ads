--  Smtplib.Message_Sources.Files -- the file-backed content source (section 20).
--
--  This is the ONLY core unit permitted to perform host file I/O. All of
--  Ada.Streams.Stream_IO and Ada.Directories are isolated here, exactly as the
--  network backend isolates GNAT.Sockets; the general core boundary audit in
--  tools/check_smtplib forbids those with-clauses everywhere in src/ except this
--  file-source unit. Nothing about a filesystem escapes into the streaming
--  abstraction the SMTP engine consumes.
--
--  A file source is Reopenable (it can be re-read from the start for a retry),
--  knows its size exactly from the file metadata, is seekable, and declares
--  stable content. The path is copied into the handle (a path is small); the
--  file's octets stay on disk behind the handle.
--
--  A consistency policy governs how a change to the file between open and read
--  is handled:
--    Best_Effort     -- no consistency check; read whatever is there.
--    Verify_Metadata -- snapshot size and modification time at open; a read
--                       fails with a content-changed error if either differs.
--    Verify_Content  -- fingerprint the content at construction; open fails with
--                       a content-changed error if the fingerprint differs.
private with Ada.Calendar;
private with Ada.Directories;
private with Ada.Streams.Stream_IO;
private with Interfaces;
with Smtplib.Text;

package Smtplib.Message_Sources.Files is

   --  Not Preelaborate: this unit depends on Ada.Directories and Ada.Calendar,
   --  which are not preelaborable. It is the sole core unit that touches the
   --  filesystem, so the impurity is confined here.

   --  Longest file path a source retains.
   Max_Path_Length : constant := 4096;

   --  How strictly a change to the backing file is detected.
   type Consistency_Policy is
     (Best_Effort,      --  no consistency check
      Verify_Metadata,  --  size + modification time must not change under a read
      Verify_Content);  --  content fingerprint must match between build and open

   --  A content source backed by a file on disk. Limited: one logical owner.
   type File_Source is limited new Content_Source with private;

   --  Build a file source over Path with the given policy. Reads the file
   --  metadata (and, under Verify_Content, fingerprints the content) so the
   --  declared size is stable. A missing or unreadable file yields a source that
   --  is not valid and whose Open reports Open_Failed. Path longer than
   --  Max_Path_Length is truncated (and will therefore not resolve).
   --  @param Src The source to initialize.
   --  @param Path The filesystem path to the backing file.
   --  @param Policy The consistency policy.
   procedure Create
     (Src    : out File_Source;
      Path   : String;
      Policy : Consistency_Policy := Best_Effort);

   --  Whether the backing file existed and was readable at construction.
   --  @param Src The source to inspect.
   --  @return True when the file metadata was read successfully.
   function Is_Valid (Src : File_Source) return Boolean;

   overriding function Capabilities
     (Src : File_Source) return Source_Capabilities;
   overriding procedure Open
     (Src     : in out File_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome);
   overriding procedure Read
     (Src    : in out File_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome);
   overriding procedure Close (Src : in out File_Source);
   overriding function Last_Error
     (Src : File_Source) return Smtplib.Errors.Error;

private

   package Paths is new Smtplib.Text.Bounded (Max_Path_Length);

   type Failure_Reason is (None, Missing_File, Content_Changed, Io_Error);

   type File_Source is limited new Content_Source with record
      Path        : Paths.Bounded_String := Paths.Empty;
      Policy      : Consistency_Policy    := Best_Effort;
      Valid       : Boolean               := False;
      Failure     : Failure_Reason        := None;
      Byte_Size   : Ada.Directories.File_Size := 0;
      Fingerprint : Interfaces.Unsigned_64 := 0;
      --  Open-time state.
      Handle      : Ada.Streams.Stream_IO.File_Type;
      Is_Open     : Boolean               := False;
      Ended       : Boolean               := False;
      Base_Size   : Ada.Directories.File_Size := 0;
      Base_Mtime  : Ada.Calendar.Time      := Ada.Calendar.Clock;
   end record;

end Smtplib.Message_Sources.Files;
