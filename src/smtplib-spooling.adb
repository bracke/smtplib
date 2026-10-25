--  Host-I/O dependencies: Ada.Streams.Stream_IO is private-withed by the spec
--  (visible in this body) and drives the read-back of a frozen spool file;
--  Ada.Directories and the protocol octet-sink interface are added here. The
--  secure create path uses a minimal POSIX binding (Interfaces.C + GNAT.OS_Lib);
--  see the "Secure temporary-file creation" section below. All spooling host I/O
--  -- Stream_IO, Ada.Directories, and the POSIX primitive -- is isolated to this
--  single unit; the tools/check_smtplib boundary audit exempts it alone.
with Ada.Directories;
with Interfaces.C;
with GNAT.OS_Lib;
with Smtplib.Protocol;

package body Smtplib.Spooling is

   use Ada.Streams;
   package Sio renames Ada.Streams.Stream_IO;
   package Dirs renames Ada.Directories;
   package MS renames Smtplib.Message_Sources;
   package Ser renames Smtplib.Serialization;
   package OS renames GNAT.OS_Lib;

   use type Smtplib.Limits.Limit_Value;
   use type Interfaces.C.int;
   use type OS.File_Descriptor;

   Read_Chunk : constant := 4096;

   ---------------------------------------------------------------------------
   --  Limit conversions
   ---------------------------------------------------------------------------

   function To_Octets (V : Smtplib.Limits.Limit_Value) return Octet_Count is
     (Octet_Count (V));

   function To_Count (V : Smtplib.Limits.Limit_Value) return Natural is
     (if V > Smtplib.Limits.Limit_Value (Natural'Last)
      then Natural'Last else Natural (V));

   ---------------------------------------------------------------------------
   --  Structured errors
   ---------------------------------------------------------------------------

   function Make_Error (Reason : Spool_Failure) return Smtplib.Errors.Error is
      use Smtplib.Errors;
      function E (K : Error_Kind; Key : String) return Smtplib.Errors.Error is
        (Make (Kind        => K,
               Domain      => Spooling_Domain,
               Phase       => Spooling_Phase,
               Message_Key => Key));
   begin
      case Reason is
         when No_Failure =>
            return E (Internal_Error, "smtplib.spooling.no-error");
         when Not_Permitted =>
            return E (Permission_Denied, "smtplib.spooling.not-permitted");
         when Backend_Not_Supported =>
            return E (Not_Supported, "smtplib.spooling.backend-not-supported");
         when No_Directory =>
            return E (Invalid_Input, "smtplib.spooling.no-directory");
         when Over_Limit =>
            return E (Limit_Exceeded, "smtplib.spooling.over-limit");
         when Already_Exists =>
            return E (Conflict, "smtplib.spooling.already-exists");
         when File_Error =>
            return E (Unavailable, "smtplib.spooling.file-error");
         when Serialize_Error =>
            return E (Internal_Error, "smtplib.spooling.serialize-failed");
      end case;
   end Make_Error;

   ---------------------------------------------------------------------------
   --  Policy constructors and accessors
   ---------------------------------------------------------------------------

   function Memory_Spool
     (Limits : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults) return Spool_Policy
   is (Permitted  => True,
       Kind       => Memory_Only,
       Dir        => Dir_Store.Empty,
       Max_In_Mem => To_Octets (Limits.Max_In_Memory_Spool_Size),
       Max_Total  => To_Octets (Limits.Max_Total_Spool_Size),
       Max_Files  => To_Count (Limits.Max_Spool_File_Count),
       Threshold  => To_Octets (Limits.Max_In_Memory_Spool_Size));

   function File_Spool
     (Directory : String;
      Limits    : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults) return Spool_Policy
   is (Permitted  => True,
       Kind       => File_Only,
       Dir        => Dir_Store.Clamp (Directory),
       Max_In_Mem => To_Octets (Limits.Max_In_Memory_Spool_Size),
       Max_Total  => To_Octets (Limits.Max_Total_Spool_Size),
       Max_Files  => To_Count (Limits.Max_Spool_File_Count),
       Threshold  => 0);

   function Memory_Then_File_Spool
     (Directory : String;
      Threshold : Octet_Count := 0;
      Limits    : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults) return Spool_Policy
   is (Permitted  => True,
       Kind       => Memory_Then_File,
       Dir        => Dir_Store.Clamp (Directory),
       Max_In_Mem => To_Octets (Limits.Max_In_Memory_Spool_Size),
       Max_Total  => To_Octets (Limits.Max_Total_Spool_Size),
       Max_Files  => To_Count (Limits.Max_Spool_File_Count),
       Threshold  =>
         (if Threshold = 0
          then To_Octets (Limits.Max_In_Memory_Spool_Size)
          else Threshold));

   function Backend (Policy : Spool_Policy) return Spool_Backend is
     (Policy.Kind);

   function Is_Permitted (Policy : Spool_Policy) return Boolean is
     (Policy.Permitted);

   function Spool_Directory (Policy : Spool_Policy) return String is
     (Dir_Store.To_String (Policy.Dir));

   ---------------------------------------------------------------------------
   --  Sealed-message accessors
   ---------------------------------------------------------------------------

   function Is_Sealed (Sealed : Sealed_Message) return Boolean is
     (Sealed.State in Memory_Backed | File_Backed);

   function Sealed_Size (Sealed : Sealed_Message) return Octet_Count is
     (Sealed.Total);

   function Is_File_Backed (Sealed : Sealed_Message) return Boolean is
     (Sealed.State = File_Backed);

   function Integrity_Enabled (Sealed : Sealed_Message) return Boolean is
     (Sealed.Has_Digest);

   ---------------------------------------------------------------------------
   --  Spool-file path helper
   ---------------------------------------------------------------------------

   function Spool_Path (Sealed : Sealed_Message) return String is
     (Dir_Store.To_String (Sealed.Dir) & "/" & Name_Store.To_String (Sealed.Name));

   ---------------------------------------------------------------------------
   --  Secure temporary-file creation (SECURITY-SENSITIVE)
   --
   --  Unpredictable name (from the injected Random_Source), a configured spool
   --  directory (NEVER the current working directory), and a single atomic POSIX
   --  open(2) that both creates-new-or-fails and sets owner-only permissions --
   --  see Secure_Create below.
   ---------------------------------------------------------------------------

   --  POSIX secure-create primitive (host-isolated to this spool unit).
   --
   --  One open(2) syscall performs BOTH security-critical steps ATOMICALLY:
   --    * O_CREAT or O_EXCL -- create-new-or-fail. If the path already exists the
   --      call fails with EEXIST, so a spool never overwrites or races onto an
   --      existing path. This is a TRUE exclusive create: there is no
   --      Ada.Directories.Exists precheck and therefore no TOCTOU window between
   --      a check and the create.
   --    * mode 8#600# -- the file is created owner-only (rw-------) in the SAME
   --      syscall, so it never exists on disk with wider (umask-derived)
   --      permissions for even an instant.
   --
   --  POSIX-ONLY. The open(2) flag values below are the POSIX/Linux <fcntl.h>
   --  ABI, matching the environment the GNAT.Sockets host network backend
   --  targets. A non-POSIX host would supply its own secure-create primitive
   --  here; the contract it must honour is exactly "atomic exclusive create +
   --  owner-only mode". The returned int is directly a GNAT.OS_Lib file
   --  descriptor, written and closed with GNAT.OS_Lib.Write / Close.

   O_Wronly : constant Interfaces.C.int := 8#000001#;   --  O_WRONLY
   O_Creat  : constant Interfaces.C.int := 8#000100#;   --  O_CREAT
   O_Excl   : constant Interfaces.C.int := 8#000200#;   --  O_EXCL

   --  O_WRONLY | O_CREAT | O_EXCL. The three flag bits are disjoint, so the sum
   --  equals their bitwise-or (Interfaces.C.int is signed, with no "or").
   Create_Flags : constant Interfaces.C.int := O_Wronly + O_Creat + O_Excl;

   Owner_Rw : constant Interfaces.C.unsigned := 8#600#; --  rw------- (mode_t)

   EEXIST : constant Integer := 17;                     --  POSIX/Linux errno

   --  int open(const char *path, int flags, mode_t mode). Bound with the mode
   --  argument fixed: this call site is always the create case (O_CREAT), which
   --  always supplies a mode. On the SysV/AMD64 ABI the variadic mode is passed
   --  identically to a fixed third argument.
   function C_Open
     (Path  : Interfaces.C.char_array;
      Flags : Interfaces.C.int;
      Mode  : Interfaces.C.unsigned) return Interfaces.C.int
     with Import, Convention => C, External_Name => "open";

   --  Atomically create Path owner-only-exclusive and return its descriptor.
   --  Ok is False on any failure; Reason distinguishes Already_Exists (EEXIST,
   --  the exclusive-create-fails path) from a generic File_Error.
   procedure Secure_Create
     (Path   : String;
      Fd     : out OS.File_Descriptor;
      Reason : out Spool_Failure;
      Ok     : out Boolean)
   is
      Raw : Interfaces.C.int;
   begin
      Fd     := OS.Invalid_FD;
      Reason := File_Error;
      Ok     := False;

      Raw := C_Open (Interfaces.C.To_C (Path), Create_Flags, Owner_Rw);
      if Raw < 0 then
         if OS.Errno = EEXIST then
            Reason := Already_Exists;   --  exclusive create refused a collision
         else
            Reason := File_Error;
         end if;
         return;
      end if;

      Fd     := OS.File_Descriptor (Raw);
      Reason := No_Failure;
      Ok     := True;
   exception
      when others =>
         Fd     := OS.Invalid_FD;
         Reason := File_Error;
         Ok     := False;
   end Secure_Create;

   function Hex_Digit (N : Octet) return Character is
     (if N < 10
      then Character'Val (Character'Pos ('0') + Natural (N))
      else Character'Val (Character'Pos ('a') + Natural (N - 10)));

   --  Derive an unpredictable spool-file basename from the injected random
   --  source (16 octets -> 32 hex chars). Not a counter, pid, or timestamp.
   function Random_Name
     (Random : in out Smtplib.Extensions.Random_Source'Class) return String
   is
      Bytes : Octet_Array (1 .. 16);
      Hex   : String (1 .. 32);
   begin
      Random.Fill (Bytes);
      for I in Bytes'Range loop
         Hex (2 * I - 1) := Hex_Digit (Bytes (I) / 16);
         Hex (2 * I)     := Hex_Digit (Bytes (I) mod 16);
      end loop;
      return "smtplib-spool-" & Hex & ".tmp";
   end Random_Name;

   --  Create a fresh spool file for Target under Policy's directory with an
   --  unpredictable name, atomically (Secure_Create): exclusive create-new-or-
   --  fail AND owner-only 0600 in a single syscall -- no TOCTOU window and no
   --  moment where the file exists with wider permissions. Never uses the current
   --  directory. On success Target records the directory and opaque basename
   --  (privacy-minimal: no subject/addresses/full path) and File_Live is set so
   --  cleanup will unlink it. Reason carries the structured failure on Ok = False.
   procedure Create_Spool_File
     (Target : in out Sealed_Message;
      Policy : Spool_Policy;
      Random : in out Smtplib.Extensions.Random_Source'Class;
      Handle : out OS.File_Descriptor;
      Reason : out Spool_Failure;
      Ok     : out Boolean)
   is
      Dir  : constant String := Dir_Store.To_String (Policy.Dir);
      Base : constant String := Random_Name (Random);
      Path : constant String := Dir & "/" & Base;
   begin
      Handle := OS.Invalid_FD;
      Reason := File_Error;
      Ok     := False;

      if Dir = "" then                 --  never the current working directory
         Reason := No_Directory;
         return;
      end if;
      if 1 > Policy.Max_Files then      --  spool-file-count bound
         Reason := Over_Limit;
         return;
      end if;

      Secure_Create (Path, Handle, Reason, Ok);
      if not Ok then
         return;
      end if;

      Target.Dir       := Dir_Store.Clamp (Dir);
      Target.Name      := Name_Store.Clamp (Base);
      Target.File_Live := True;
      Reason := No_Failure;
      Ok := True;
   exception
      when others =>
         Handle := OS.Invalid_FD;
         Reason := File_Error;
         Ok     := False;
   end Create_Spool_File;

   ---------------------------------------------------------------------------
   --  The spool write sink: the octet sink Seal serializes INTO.
   ---------------------------------------------------------------------------

   type Spool_Sink
     (Target : not null access Sealed_Message;
      Policy : not null access constant Spool_Policy;
      Random : not null access Smtplib.Extensions.Random_Source'Class;
      Digest : access Digest_Sink'Class) is
     limited new Smtplib.Protocol.Octet_Sink with record
      Failed      : Boolean       := False;
      Fail_Reason : Spool_Failure := No_Failure;
      Spilled     : Boolean       := False;   --  Memory_Then_File spilled to file
      Wrote_File  : Boolean       := False;   --  a spool file was created
      Total       : Octet_Count   := 0;
      Mem_Used    : Natural       := 0;       --  bytes staged in Target.Mem
      Handle      : OS.File_Descriptor := OS.Invalid_FD;
   end record;

   --  Primitive operations declared immediately after the type (before the
   --  helpers freeze it), so the Octet_Sink override is not "too late".
   overriding procedure Put
     (Sink : in out Spool_Sink;
      Data : Octet_Array;
      Ok   : out Boolean);

   procedure Append_Memory (Sink : in out Spool_Sink'Class; Data : Octet_Array);
   procedure Ensure_File (Sink : in out Spool_Sink'Class; Ok : out Boolean);
   procedure Write_File
     (Sink : in out Spool_Sink'Class; Data : Octet_Array; Ok : out Boolean);

   procedure Append_Memory (Sink : in out Spool_Sink'Class; Data : Octet_Array) is
   begin
      for O of Data loop
         Sink.Mem_Used := Sink.Mem_Used + 1;
         Sink.Target.Mem (Sink.Mem_Used) := O;
      end loop;
   end Append_Memory;

   procedure Ensure_File (Sink : in out Spool_Sink'Class; Ok : out Boolean) is
      Reason : Spool_Failure;
   begin
      if Sink.Wrote_File then
         Ok := True;
         return;
      end if;
      Create_Spool_File
        (Sink.Target.all, Sink.Policy.all, Sink.Random.all,
         Sink.Handle, Reason, Ok);
      if not Ok then
         Sink.Failed      := True;
         Sink.Fail_Reason := Reason;
         return;
      end if;
      Sink.Wrote_File := True;
   end Ensure_File;

   procedure Write_File
     (Sink : in out Spool_Sink'Class; Data : Octet_Array; Ok : out Boolean)
   is
      Buf     : Stream_Element_Array (1 .. Stream_Element_Offset (Data'Length));
      Written : Integer;
   begin
      if Data'Length = 0 then
         Ok := True;
         return;
      end if;
      for I in Data'Range loop
         Buf (Stream_Element_Offset (I - Data'First + 1)) :=
           Stream_Element (Data (I));
      end loop;
      Written := OS.Write (Sink.Handle, Buf'Address, Integer (Buf'Length));
      if Written /= Integer (Buf'Length) then   --  short write / disk full
         Sink.Failed      := True;
         Sink.Fail_Reason := File_Error;
         Ok := False;
      else
         Ok := True;
      end if;
   exception
      when others =>
         Sink.Failed      := True;
         Sink.Fail_Reason := File_Error;
         Ok := False;
   end Write_File;

   overriding procedure Put
     (Sink : in out Spool_Sink;
      Data : Octet_Array;
      Ok   : out Boolean)
   is
      New_Total : constant Octet_Count := Sink.Total + Octet_Count (Data'Length);
   begin
      if Sink.Failed then
         Ok := False;
         return;
      end if;

      --  Total spool bound (invariant CORE-003): over -> bounded failure.
      if New_Total > Sink.Policy.Max_Total then
         Sink.Failed      := True;
         Sink.Fail_Reason := Over_Limit;
         Ok := False;
         return;
      end if;

      case Sink.Policy.Kind is
         when Memory_Only =>
            if New_Total > Sink.Policy.Max_In_Mem
              or else New_Total > Octet_Count (Max_Spool_Memory)
            then
               Sink.Failed      := True;
               Sink.Fail_Reason := Over_Limit;
               Ok := False;
               return;
            end if;
            Append_Memory (Sink, Data);

         when File_Only =>
            Ensure_File (Sink, Ok);
            if not Ok then
               return;
            end if;
            Write_File (Sink, Data, Ok);
            if not Ok then
               return;
            end if;

         when Memory_Then_File =>
            if not Sink.Spilled
              and then New_Total <= Sink.Policy.Threshold
              and then New_Total <= Octet_Count (Max_Spool_Memory)
            then
               Append_Memory (Sink, Data);
            else
               --  Transition: create the file, flush the already-buffered bytes,
               --  then continue with the remaining stream. Exact bytes preserved.
               Ensure_File (Sink, Ok);
               if not Ok then
                  return;
               end if;
               if not Sink.Spilled and then Sink.Mem_Used > 0 then
                  Write_File (Sink, Sink.Target.Mem (1 .. Sink.Mem_Used), Ok);
                  if not Ok then
                     return;
                  end if;
               end if;
               Sink.Spilled := True;
               Write_File (Sink, Data, Ok);
               if not Ok then
                  return;
               end if;
            end if;

         when Caller_Provided =>
            Sink.Failed      := True;
            Sink.Fail_Reason := Backend_Not_Supported;
            Ok := False;
            return;
      end case;

      --  Feed the integrity digest with the exact captured octets.
      if Sink.Digest /= null then
         Sink.Digest.Update (Data);
      end if;

      Sink.Total := New_Total;
      Ok := True;
   end Put;

   ---------------------------------------------------------------------------
   --  Store lifecycle helpers
   ---------------------------------------------------------------------------

   procedure Reset_Store (Sealed : in out Sealed_Message) is
   begin
      Sealed.State      := Unsealed;
      Sealed.Failure    := No_Failure;
      Sealed.Total      := 0;
      Sealed.Mem_Used   := 0;
      Sealed.Dir        := Dir_Store.Empty;
      Sealed.Name       := Name_Store.Empty;
      Sealed.File_Live  := False;
      Sealed.Has_Digest := False;
      Sealed.Expected   := (Length => 0, Bytes => [others => 0]);
      Sealed.Read_Open  := False;
      Sealed.Cursor     := 0;
      Sealed.Read_Ended := False;
   end Reset_Store;

   procedure Fail_Store
     (Sealed : in out Sealed_Message; Reason : Spool_Failure) is
   begin
      Sealed.State   := Failed;
      Sealed.Failure := Reason;
   end Fail_Store;

   procedure Dispose (Sealed : in out Sealed_Message) is
   begin
      if Sealed.Read_Open and then Sio.Is_Open (Sealed.Read_Handle) then
         Sio.Close (Sealed.Read_Handle);
      end if;
      Sealed.Read_Open := False;

      if Sealed.File_Live then
         declare
            Path : constant String := Spool_Path (Sealed);
         begin
            if Dirs.Exists (Path) then
               Dirs.Delete_File (Path);
            end if;
         exception
            when others =>
               null;   --  robust on error paths: never propagate
         end;
      end if;
      Sealed.File_Live := False;
   exception
      when others =>
         Sealed.Read_Open := False;
         Sealed.File_Live := False;
   end Dispose;

   overriding procedure Finalize (Sealed : in out Sealed_Message) is
   begin
      Dispose (Sealed);
   end Finalize;

   ---------------------------------------------------------------------------
   --  Seal
   ---------------------------------------------------------------------------

   procedure Seal
     (Message : Smtplib.Messages.Finalized_Message;
      Plan    : Smtplib.Serialization.Serialization_Plan;
      Policy  : Spool_Policy;
      Random  : in out Smtplib.Extensions.Random_Source'Class;
      Context : Seal_Context := Smtplib.Serialization.Default_Context;
      Digest  : access Digest_Sink'Class := null;
      Sealed  : in out Sealed_Message;
      Outcome : out Seal_Outcome)
   is
      Local_Policy : aliased constant Spool_Policy := Policy;

      procedure Fail_With (Reason : Spool_Failure) is
      begin
         Dispose (Sealed);
         Reset_Store (Sealed);
         Fail_Store (Sealed, Reason);
         Outcome := (Ok => False, The_Error => Make_Error (Reason), Sealed => 0);
      end Fail_With;
   begin
      --  Reclaim any prior state this store held (idempotent, unlinks a file).
      Dispose (Sealed);
      Reset_Store (Sealed);

      if not Policy.Permitted then         --  spooling disabled unless permitted
         Fail_With (Not_Permitted);
         return;
      end if;
      if Policy.Kind = Caller_Provided then
         Fail_With (Backend_Not_Supported);
         return;
      end if;
      if Policy.Kind in File_Only | Memory_Then_File
        and then Dir_Store.Length (Policy.Dir) = 0
      then
         Fail_With (No_Directory);
         return;
      end if;

      declare
         Snk : Spool_Sink
                 (Target => Sealed'Unchecked_Access,
                  Policy => Local_Policy'Access,
                  Random => Random'Unchecked_Access,
                  Digest => Digest);
         SO      : Ser.Serialize_Outcome;
         File_Ok : Boolean;
      begin
         --  A File_Only spool always yields a file, even for an empty message,
         --  so create it eagerly.
         if Policy.Kind = File_Only then
            Ensure_File (Snk, File_Ok);
            if not File_Ok then
               --  Surface the structured reason Ensure_File recorded (e.g. an
               --  exclusive-create collision reports Already_Exists, not a
               --  generic file error).
               Fail_With
                 ((if Snk.Fail_Reason = No_Failure
                   then File_Error else Snk.Fail_Reason));
               return;
            end if;
         end if;

         Ser.Serialize (Message, Plan, Snk, Context, SO);

         if Snk.Failed or else not Ser.Is_Success (SO) then
            if Snk.Wrote_File and then Snk.Handle /= OS.Invalid_FD then
               OS.Close (Snk.Handle);
               Snk.Handle := OS.Invalid_FD;
            end if;
            Fail_With
              ((if Snk.Failed then Snk.Fail_Reason else Serialize_Error));
            return;
         end if;

         --  Freeze the store.
         if Snk.Wrote_File then
            if Snk.Handle /= OS.Invalid_FD then
               OS.Close (Snk.Handle);
               Snk.Handle := OS.Invalid_FD;
            end if;
            Sealed.State := File_Backed;
         else
            Sealed.State    := Memory_Backed;
            Sealed.Mem_Used := Snk.Mem_Used;
         end if;
         Sealed.Total := Snk.Total;

         if Digest /= null then
            Sealed.Has_Digest := True;
            Digest.Finish (Sealed.Expected);
         end if;

         Outcome :=
           (Ok => True, The_Error => Make_Error (No_Failure), Sealed => Snk.Total);
      end;
   end Seal;

   ---------------------------------------------------------------------------
   --  Verify_Integrity
   ---------------------------------------------------------------------------

   procedure Verify_Integrity
     (Sealed : in out Sealed_Message;
      Digest : in out Digest_Sink'Class;
      Result : out Boolean)
   is
      Ctx    : MS.Operation_Context;
      Open_R : MS.Open_Outcome;
      Chunk  : Octet_Array (1 .. Read_Chunk);
      Last   : Natural;
      St     : MS.Read_Outcome := MS.End_Of_Data;
      Got    : Digest_Value;
      use type MS.Open_Outcome;
      use type MS.Read_Outcome;
   begin
      if not Sealed.Has_Digest then
         Result := True;                --  nothing was captured to check
         return;
      end if;

      Sealed.Open (Ctx, Open_R);
      if Open_R /= MS.Opened then
         Result := False;
         return;
      end if;

      loop
         Sealed.Read (Chunk, Last, St);
         exit when St /= MS.Data_Available;
         Digest.Update (Chunk (Chunk'First .. Last));
      end loop;
      Sealed.Close;

      if St /= MS.End_Of_Data then
         Result := False;
         return;
      end if;

      Digest.Finish (Got);
      Result := Got = Sealed.Expected;
   end Verify_Integrity;

   ---------------------------------------------------------------------------
   --  Content_Source implementation (read-back of the frozen bytes)
   ---------------------------------------------------------------------------

   overriding function Capabilities
     (Src : Sealed_Message) return MS.Source_Capabilities
   is (Repeatability => Random_Access,
       Size          =>
         (if Src.State in Memory_Backed | File_Backed
          then Exact_Size (Src.Total) else Unknown_Size),
       Seekable      => True,
       Stability     => MS.Stable);

   overriding procedure Open
     (Src     : in out Sealed_Message;
      Context : MS.Operation_Context;
      Result  : out MS.Open_Outcome)
   is
      pragma Unreferenced (Context);
   begin
      if Src.State not in Memory_Backed | File_Backed then
         Result := MS.Open_Failed;
         return;
      end if;

      if Src.Read_Open and then Sio.Is_Open (Src.Read_Handle) then
         Sio.Close (Src.Read_Handle);
      end if;
      Src.Read_Open  := False;
      Src.Cursor     := 0;
      Src.Read_Ended := False;

      if Src.State = File_Backed then
         Sio.Open (Src.Read_Handle, Sio.In_File, Spool_Path (Src), Form => "shared=no");
      end if;

      Src.Read_Open := True;
      Result        := MS.Opened;
   exception
      when others =>
         Src.Read_Open := False;
         Result        := MS.Open_Failed;
   end Open;

   overriding procedure Read
     (Src    : in out Sealed_Message;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out MS.Read_Outcome) is
   begin
      Into := [others => 0];

      if not Src.Read_Open or else Src.Read_Ended then
         Last   := Into'First - 1;
         Status := MS.End_Of_Data;
         return;
      end if;

      case Src.State is
         when Memory_Backed =>
            if Src.Cursor >= Src.Mem_Used then
               Src.Read_Ended := True;
               Last           := Into'First - 1;
               Status         := MS.End_Of_Data;
            else
               declare
                  N : constant Natural :=
                    Natural'Min (Into'Length, Src.Mem_Used - Src.Cursor);
               begin
                  Into (Into'First .. Into'First + N - 1) :=
                    Src.Mem (Src.Cursor + 1 .. Src.Cursor + N);
                  Src.Cursor := Src.Cursor + N;
                  Last       := Into'First + N - 1;
                  Status     := MS.Data_Available;
               end;
            end if;

         when File_Backed =>
            declare
               Buf     : Stream_Element_Array
                           (1 .. Stream_Element_Offset (Into'Length));
               SE_Last : Stream_Element_Offset;
            begin
               Sio.Read (Src.Read_Handle, Buf, SE_Last);
               if SE_Last < Buf'First then
                  Src.Read_Ended := True;
                  Last           := Into'First - 1;
                  Status         := MS.End_Of_Data;
               else
                  for I in Buf'First .. SE_Last loop
                     Into (Into'First + Natural (I - Buf'First)) :=
                       Octet (Buf (I));
                  end loop;
                  Last   := Into'First + Natural (SE_Last - Buf'First);
                  Status := MS.Data_Available;
               end if;
            end;

         when others =>
            Last   := Into'First - 1;
            Status := MS.Read_Failed;
      end case;
   exception
      when others =>
         Src.Read_Ended := True;
         Last           := Into'First - 1;
         Status         := MS.Read_Failed;
   end Read;

   overriding procedure Close (Src : in out Sealed_Message) is
   begin
      if Src.Read_Open and then Sio.Is_Open (Src.Read_Handle) then
         Sio.Close (Src.Read_Handle);
      end if;
      Src.Read_Open := False;
   exception
      when others =>
         Src.Read_Open := False;
   end Close;

   overriding function Last_Error
     (Src : Sealed_Message) return Smtplib.Errors.Error is
   begin
      if Src.Failure = No_Failure then
         return MS.Source_Error ("smtplib.spooling.no-error");
      else
         return Make_Error (Src.Failure);
      end if;
   end Last_Error;

   ---------------------------------------------------------------------------
   --  Seal_Outcome accessors
   ---------------------------------------------------------------------------

   function Is_Success (Outcome : Seal_Outcome) return Boolean is
     (Outcome.Ok);

   function Error (Outcome : Seal_Outcome) return Smtplib.Errors.Error is
     (Outcome.The_Error);

   function Bytes_Sealed (Outcome : Seal_Outcome) return Octet_Count is
     (Outcome.Sealed);

end Smtplib.Spooling;
