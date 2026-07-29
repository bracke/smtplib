--  Host-I/O dependencies: Ada.Streams.Stream_IO is private-withed by the spec
--  (visible in this body); Ada.Directories and the protocol octet-sink interface
--  are added here. All spooling host I/O is isolated to this single unit.
with Ada.Directories;
with Smtplib.Protocol;

package body Smtplib.Spooling is

   use Ada.Streams;
   package Sio renames Ada.Streams.Stream_IO;
   package Dirs renames Ada.Directories;
   package MS renames Smtplib.Message_Sources;
   package Ser renames Smtplib.Serialization;

   use type Smtplib.Limits.Limit_Value;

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
   --  directory (NEVER the current working directory), exclusive
   --  create-new-or-fail, and restrictive permissions. See Restrict_To_Owner
   --  for the permission-handling note.
   ---------------------------------------------------------------------------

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

   --  Best-effort restriction of a freshly created spool file to owner-only
   --  access. Standard Ada exposes no chmod, so enforcement here relies on the
   --  spool directory being owner-only and the process umask; the concrete
   --  Phase-17 backend may tighten this with a host primitive. Kept as an
   --  explicit seam so the security intent is visible and localized.
   procedure Restrict_To_Owner (Path : String) is
      pragma Unreferenced (Path);
   begin
      null;
   end Restrict_To_Owner;

   --  Create a fresh spool file for Target under Policy's directory with an
   --  unpredictable name. Exclusive: Ada has no O_EXCL, so we refuse an existing
   --  path (a residual TOCTOU window is closed in practice by the unpredictable
   --  name). Never uses the current directory. On success Target records the
   --  directory and opaque basename (privacy-minimal: no subject/addresses/full
   --  path) and File_Live is set so cleanup will unlink it.
   procedure Create_Spool_File
     (Target : in out Sealed_Message;
      Policy : Spool_Policy;
      Random : in out Smtplib.Extensions.Random_Source'Class;
      Handle : out Sio.File_Type;
      Ok     : out Boolean)
   is
      Dir  : constant String := Dir_Store.To_String (Policy.Dir);
      Base : constant String := Random_Name (Random);
      Path : constant String := Dir & "/" & Base;
   begin
      Ok := False;

      if Dir = "" then                 --  never the current working directory
         return;
      end if;
      if 1 > Policy.Max_Files then      --  spool-file-count bound
         return;
      end if;
      if Dirs.Exists (Path) then        --  exclusive: never clobber/race a path
         return;
      end if;

      Sio.Create (Handle, Sio.Out_File, Path);
      Restrict_To_Owner (Path);

      Target.Dir       := Dir_Store.Clamp (Dir);
      Target.Name      := Name_Store.Clamp (Base);
      Target.File_Live := True;
      Ok := True;
   exception
      when others =>
         Ok := False;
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
      Handle      : Sio.File_Type;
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
   begin
      if Sink.Wrote_File then
         Ok := True;
         return;
      end if;
      Create_Spool_File
        (Sink.Target.all, Sink.Policy.all, Sink.Random.all, Sink.Handle, Ok);
      if not Ok then
         Sink.Failed      := True;
         Sink.Fail_Reason := File_Error;
         return;
      end if;
      Sink.Wrote_File := True;
   end Ensure_File;

   procedure Write_File
     (Sink : in out Spool_Sink'Class; Data : Octet_Array; Ok : out Boolean)
   is
      Buf : Stream_Element_Array (1 .. Stream_Element_Offset (Data'Length));
   begin
      if Data'Length = 0 then
         Ok := True;
         return;
      end if;
      for I in Data'Range loop
         Buf (Stream_Element_Offset (I - Data'First + 1)) :=
           Stream_Element (Data (I));
      end loop;
      Sio.Write (Sink.Handle, Buf);
      Ok := True;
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
               Fail_With (File_Error);
               return;
            end if;
         end if;

         Ser.Serialize (Message, Plan, Snk, Context, SO);

         if Snk.Failed or else not Ser.Is_Success (SO) then
            if Snk.Wrote_File and then Sio.Is_Open (Snk.Handle) then
               Sio.Close (Snk.Handle);
            end if;
            Fail_With
              ((if Snk.Failed then Snk.Fail_Reason else Serialize_Error));
            return;
         end if;

         --  Freeze the store.
         if Snk.Wrote_File then
            if Sio.Is_Open (Snk.Handle) then
               Sio.Close (Snk.Handle);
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
         Sio.Open (Src.Read_Handle, Sio.In_File, Spool_Path (Src));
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
