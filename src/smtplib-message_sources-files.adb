--  All host-I/O dependencies (Ada.Streams.Stream_IO, Ada.Directories,
--  Ada.Calendar) are private-withed by the spec, which makes them visible in
--  this body as well; no further with-clauses are needed here.

package body Smtplib.Message_Sources.Files is

   use Ada.Streams;
   package Sio renames Ada.Streams.Stream_IO;
   package Dirs renames Ada.Directories;

   use type Ada.Calendar.Time;
   use type Dirs.File_Size;
   use type Dirs.File_Kind;
   use type Interfaces.Unsigned_64;

   Read_Chunk : constant := 4096;

   ---------------------------------------------------------------------------
   --  Content fingerprint (FNV-1a, 64-bit). A non-cryptographic change detector
   --  used only to notice that a file's bytes differ between build and open.
   ---------------------------------------------------------------------------

   function Compute_Fingerprint (Path : String) return Interfaces.Unsigned_64 is
      use Interfaces;
      Fnv_Offset : constant Unsigned_64 := 16#cbf29ce484222325#;
      Fnv_Prime  : constant Unsigned_64 := 16#00000100000001b3#;
      F    : Sio.File_Type;
      Buf  : Stream_Element_Array (1 .. Read_Chunk);
      Last : Stream_Element_Offset;
      H    : Unsigned_64 := Fnv_Offset;
   begin
      Sio.Open (F, Sio.In_File, Path, Form => "shared=no");
      loop
         Sio.Read (F, Buf, Last);
         exit when Last < Buf'First;
         for I in Buf'First .. Last loop
            H := (H xor Unsigned_64 (Buf (I))) * Fnv_Prime;
         end loop;
      end loop;
      Sio.Close (F);
      return H;
   exception
      when others =>
         if Sio.Is_Open (F) then
            Sio.Close (F);
         end if;
         return 0;
   end Compute_Fingerprint;

   ---------------------------------------------------------------------------
   --  Create
   ---------------------------------------------------------------------------

   procedure Create
     (Src    : out File_Source;
      Path   : String;
      Policy : Consistency_Policy := Best_Effort)
   is
   begin
      Src.Path    := Paths.Clamp (Path);
      Src.Policy  := Policy;
      Src.Valid   := False;
      Src.Failure := Missing_File;
      Src.Is_Open := False;
      Src.Ended   := False;

      if Dirs.Exists (Path)
        and then Dirs.Kind (Path) = Dirs.Ordinary_File
      then
         Src.Byte_Size := Dirs.Size (Path);
         Src.Valid     := True;
         Src.Failure   := None;
         if Policy = Verify_Content then
            Src.Fingerprint := Compute_Fingerprint (Path);
         end if;
      end if;
   exception
      when others =>
         Src.Valid   := False;
         Src.Failure := Io_Error;
   end Create;

   function Is_Valid (Src : File_Source) return Boolean is (Src.Valid);

   ---------------------------------------------------------------------------
   --  Capabilities
   ---------------------------------------------------------------------------

   overriding function Capabilities
     (Src : File_Source) return Source_Capabilities
   is
   begin
      return
        (Repeatability => Reopenable,
         Size          =>
           (if Src.Valid
            then Exact_Size (Octet_Count (Src.Byte_Size))
            else Unknown_Size),
         Seekable      => True,
         Stability     => Stable);
   end Capabilities;

   ---------------------------------------------------------------------------
   --  Open
   ---------------------------------------------------------------------------

   overriding procedure Open
     (Src     : in out File_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome)
   is
      pragma Unreferenced (Context);
      Path : constant String := Paths.To_String (Src.Path);
   begin
      if Src.Is_Open then       --  close a prior open before reopening
         Sio.Close (Src.Handle);
         Src.Is_Open := False;
      end if;

      if not Src.Valid
        or else not Dirs.Exists (Path)
        or else Dirs.Kind (Path) /= Dirs.Ordinary_File
      then
         Src.Failure := Missing_File;
         Result      := Open_Failed;
         return;
      end if;

      if Src.Policy = Verify_Content
        and then Compute_Fingerprint (Path) /= Src.Fingerprint
      then
         Src.Failure := Content_Changed;
         Result      := Open_Failed;
         return;
      end if;

      --  Baseline for Verify_Metadata: any later divergence fails a read.
      Src.Base_Size  := Dirs.Size (Path);
      Src.Base_Mtime := Dirs.Modification_Time (Path);

      Sio.Open (Src.Handle, Sio.In_File, Path, Form => "shared=no");
      Src.Is_Open := True;
      Src.Ended   := False;
      Src.Failure := None;
      Result      := Opened;
   exception
      when others =>
         Src.Failure := Io_Error;
         Result      := Open_Failed;
   end Open;

   ---------------------------------------------------------------------------
   --  Read
   ---------------------------------------------------------------------------

   overriding procedure Read
     (Src    : in out File_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome)
   is
      Path : constant String := Paths.To_String (Src.Path);
   begin
      Into := [others => 0];

      if not Src.Is_Open or else Src.Ended then
         Last   := Into'First - 1;
         Status := End_Of_Data;
         return;
      end if;

      --  Consistency check before delivering more octets.
      if Src.Policy = Verify_Metadata then
         if not Dirs.Exists (Path)
           or else Dirs.Size (Path) /= Src.Base_Size
           or else Dirs.Modification_Time (Path) /= Src.Base_Mtime
         then
            Src.Failure := Content_Changed;
            Src.Ended   := True;
            Last        := Into'First - 1;
            Status      := Read_Failed;
            return;
         end if;
      end if;

      declare
         Buffer  : Stream_Element_Array
                     (1 .. Stream_Element_Offset (Into'Length));
         SE_Last : Stream_Element_Offset;
      begin
         Sio.Read (Src.Handle, Buffer, SE_Last);
         if SE_Last < Buffer'First then
            Src.Ended := True;
            Last      := Into'First - 1;
            Status    := End_Of_Data;
            return;
         end if;
         for I in Buffer'First .. SE_Last loop
            Into (Into'First + Natural (I - Buffer'First)) :=
              Octet (Buffer (I));
         end loop;
         Last   := Into'First + Natural (SE_Last - Buffer'First);
         Status := Data_Available;
      end;
   exception
      when others =>
         Src.Failure := Io_Error;
         Src.Ended   := True;
         Last        := Into'First - 1;
         Status      := Read_Failed;
   end Read;

   ---------------------------------------------------------------------------
   --  Close (idempotent)
   ---------------------------------------------------------------------------

   overriding procedure Close (Src : in out File_Source) is
   begin
      if Src.Is_Open and then Sio.Is_Open (Src.Handle) then
         Sio.Close (Src.Handle);
      end if;
      Src.Is_Open := False;
   exception
      when others =>
         Src.Is_Open := False;
   end Close;

   ---------------------------------------------------------------------------
   --  Last_Error
   ---------------------------------------------------------------------------

   overriding function Last_Error
     (Src : File_Source) return Smtplib.Errors.Error
   is
      function Err (Kind : Smtplib.Errors.Error_Kind; Key : String)
        return Smtplib.Errors.Error
      is (Smtplib.Errors.Make
            (Kind        => Kind,
             Domain      => Smtplib.Errors.Content_Source_Domain,
             Phase       => Smtplib.Errors.Content_Transfer_Phase,
             Message_Key => Key));
   begin
      case Src.Failure is
         when Missing_File =>
            return Err (Smtplib.Errors.Unavailable,
                        "smtplib.content-source.file-missing");
         when Content_Changed =>
            return Err (Smtplib.Errors.Conflict,
                        "smtplib.content-source.content-changed");
         when Io_Error =>
            return Err (Smtplib.Errors.Internal_Error,
                        "smtplib.content-source.file-io-error");
         when None =>
            return Source_Error ("smtplib.content-source.no-error");
      end case;
   end Last_Error;

end Smtplib.Message_Sources.Files;
