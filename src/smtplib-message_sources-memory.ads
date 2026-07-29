--  Smtplib.Message_Sources.Memory -- the in-memory built-in content sources
--  (section 20): an immutable octet buffer, a validated UTF-8 text buffer, and
--  the empty source.
--
--  Each is a small limited handle that REFERENCES caller-owned backing through
--  an access discriminant -- the octets are not copied into the source, so the
--  handle stays tiny. All three are Random_Access (hence repeatable), stable,
--  seekable, and know their size exactly, so they can back a retry without
--  spooling. The caller must keep the referenced buffer alive for the source's
--  life.
package Smtplib.Message_Sources.Memory is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Memory source: an immutable octet buffer
   ---------------------------------------------------------------------------

   --  A content source over a caller-owned octet buffer. Random_Access, exact
   --  size, stable content. Open positions at the start and may be repeated.
   type Memory_Source
     (Buffer : not null access constant Octet_Array) is
     limited new Content_Source with private;

   overriding function Capabilities
     (Src : Memory_Source) return Source_Capabilities;
   overriding procedure Open
     (Src     : in out Memory_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome);
   overriding procedure Read
     (Src    : in out Memory_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome);
   overriding procedure Close (Src : in out Memory_Source);
   overriding function Last_Error
     (Src : Memory_Source) return Smtplib.Errors.Error;

   ---------------------------------------------------------------------------
   --  Text source: a validated UTF-8 String rendered as octets
   ---------------------------------------------------------------------------

   --  A content source over a caller-owned String whose octets are its
   --  characters. Open validates the String as UTF-8 and fails (Open_Failed,
   --  malformed-input) when it is not well-formed; otherwise it behaves exactly
   --  like a memory source (Random_Access, exact size, stable).
   type Text_Source
     (Text : not null access constant String) is
     limited new Content_Source with private;

   overriding function Capabilities
     (Src : Text_Source) return Source_Capabilities;
   overriding procedure Open
     (Src     : in out Text_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome);
   overriding procedure Read
     (Src    : in out Text_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome);
   overriding procedure Close (Src : in out Text_Source);
   overriding function Last_Error
     (Src : Text_Source) return Smtplib.Errors.Error;

   --  Whether Text is well-formed UTF-8. Exposed so a caller can validate up
   --  front, before building a Text_Source.
   --  @param Text The candidate UTF-8 text.
   --  @return True when every octet sequence is a valid UTF-8 code point.
   function Is_Valid_Utf8 (Text : String) return Boolean;

   ---------------------------------------------------------------------------
   --  Empty source: immediately end-of-stream
   ---------------------------------------------------------------------------

   --  A content source that yields no octets: Read always reports End_Of_Data.
   --  Random_Access, exact size zero, stable.
   type Empty_Source is limited new Content_Source with private;

   --  A fresh empty source.
   --  @return An empty source (exact size 0).
   function Make_Empty return Empty_Source;

   overriding function Capabilities
     (Src : Empty_Source) return Source_Capabilities;
   overriding procedure Open
     (Src     : in out Empty_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome);
   overriding procedure Read
     (Src    : in out Empty_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome);
   overriding procedure Close (Src : in out Empty_Source);
   overriding function Last_Error
     (Src : Empty_Source) return Smtplib.Errors.Error;

private

   type Memory_Source
     (Buffer : not null access constant Octet_Array) is
     limited new Content_Source with record
      Cursor : Natural := 0;  --  octets already delivered this open
      Opened : Boolean := False;
   end record;

   type Text_Source
     (Text : not null access constant String) is
     limited new Content_Source with record
      Cursor : Natural := 0;
      Opened : Boolean := False;
   end record;

   type Empty_Source is limited new Content_Source with record
      Opened : Boolean := False;
   end record;

   function Make_Empty return Empty_Source is (Opened => False);

end Smtplib.Message_Sources.Memory;
