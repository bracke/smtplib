with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Ada.Directories;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Interfaces;
with Interfaces.C;
with System;

with Smtplib;
with Smtplib.Addresses;
with Smtplib.Errors;
with Smtplib.Extensions;
with Smtplib.Headers;
with Smtplib.Limits;
with Smtplib.Messages;
with Smtplib.Mime;
with Smtplib.Message_Sources;
with Smtplib.Message_Sources.Memory;
with Smtplib.Serialization;
with Smtplib.Serialization.Sinks;
with Smtplib.Spooling;

with Protocol_Support;

package body Spooling_Tests is

   use Smtplib;
   package A renames Smtplib.Addresses;
   package H renames Smtplib.Headers;
   package M renames Smtplib.Messages;
   package MIME renames Smtplib.Mime;
   package Mem renames Smtplib.Message_Sources.Memory;
   package MS renames Smtplib.Message_Sources;
   package Ser renames Smtplib.Serialization;
   package Sinks renames Smtplib.Serialization.Sinks;
   package Sp renames Smtplib.Spooling;
   package Ext renames Smtplib.Extensions;
   package Lim renames Smtplib.Limits;
   package PS renames Protocol_Support;
   package Sio renames Ada.Streams.Stream_IO;
   package Dirs renames Ada.Directories;

   use type MS.Read_Outcome;
   use type MS.Open_Outcome;
   use type MS.Content_Stability;
   use type Sp.Spool_Backend;

   Gen_Dir : constant String := "tests/generated";

   ---------------------------------------------------------------------------
   --  Deterministic providers (fixed clock, counting id, sequential boundaries)
   ---------------------------------------------------------------------------

   function Img (N : Natural) return String is
      S : constant String := Natural'Image (N);
   begin
      return S (S'First + 1 .. S'Last);
   end Img;

   type Fixed_Clock is new M.Clock_Provider with record
      D : H.Header_Date;
   end record;
   overriding procedure Read_Now
     (Provider : in out Fixed_Clock; Value : out H.Header_Date);
   overriding procedure Read_Now
     (Provider : in out Fixed_Clock; Value : out H.Header_Date) is
   begin
      Value := Provider.D;
   end Read_Now;

   type Counting_Ids is new M.Message_Id_Provider with record
      N : Natural := 0;
   end record;
   overriding procedure Next_Message_Id
     (Provider : in out Counting_Ids; Value : out H.Message_Id);
   overriding procedure Next_Message_Id
     (Provider : in out Counting_Ids; Value : out H.Message_Id) is
   begin
      Provider.N := Provider.N + 1;
      Value :=
        H.Value (H.Make_Message_Id ("msg-" & Img (Provider.N), "test.example"));
   end Next_Message_Id;

   type Seq_Boundaries is new M.Boundary_Provider with record
      N : Natural := 0;
   end record;
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter);
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter) is
   begin
      Value := M.Make_Boundary ("b" & Img (Provider.N));
      Provider.N := Provider.N + 1;
   end Next_Boundary;

   ---------------------------------------------------------------------------
   --  Test random sources
   ---------------------------------------------------------------------------

   --  Always fills with the same fixed pattern -> the same spool-file name every
   --  time (drives the exclusive-create test with a forced collision).
   type Fixed_Random is new Ext.Random_Source with null record;
   overriding procedure Fill
     (Source : in out Fixed_Random; Buffer : out Octet_Array);
   overriding procedure Fill
     (Source : in out Fixed_Random; Buffer : out Octet_Array)
   is
      pragma Unreferenced (Source);
   begin
      Buffer := [others => 16#5A#];
   end Fill;

   --  A counter -> a different name on each Fill.
   type Counter_Random is new Ext.Random_Source with record
      N : Octet := 0;
   end record;
   overriding procedure Fill
     (Source : in out Counter_Random; Buffer : out Octet_Array);
   overriding procedure Fill
     (Source : in out Counter_Random; Buffer : out Octet_Array) is
   begin
      for I in Buffer'Range loop
         Buffer (I) := Source.N;
      end loop;
      Source.N := Source.N + 1;
   end Fill;

   ---------------------------------------------------------------------------
   --  Test digest: FNV-1a 64-bit, emitted as an 8-octet digest value.
   ---------------------------------------------------------------------------

   type Fnv_Digest is new Sp.Digest_Sink with record
      H : Interfaces.Unsigned_64 := 16#cbf29ce484222325#;
   end record;
   overriding procedure Update
     (Sink : in out Fnv_Digest; Data : Octet_Array);
   overriding procedure Finish
     (Sink : in out Fnv_Digest; Value : out Sp.Digest_Value);

   overriding procedure Update
     (Sink : in out Fnv_Digest; Data : Octet_Array)
   is
      use Interfaces;
      Prime : constant Unsigned_64 := 16#00000100000001b3#;
   begin
      for O of Data loop
         Sink.H := (Sink.H xor Unsigned_64 (O)) * Prime;
      end loop;
   end Update;

   overriding procedure Finish
     (Sink : in out Fnv_Digest; Value : out Sp.Digest_Value)
   is
      use Interfaces;
      V : Unsigned_64 := Sink.H;
   begin
      Value := (Length => 8, Bytes => [others => 0]);
      for I in reverse 1 .. 8 loop
         Value.Bytes (I) := Octet (V and 16#FF#);
         V := Shift_Right (V, 8);
      end loop;
   end Finish;

   ---------------------------------------------------------------------------
   --  Filesystem helpers over a spool directory (no spool name is exposed).
   ---------------------------------------------------------------------------

   procedure Fresh_Dir (Path : String) is
   begin
      if Dirs.Exists (Path) then
         Dirs.Delete_Tree (Path);
      end if;
      Dirs.Create_Path (Path);
   end Fresh_Dir;

   function Count_Files (Path : String) return Natural is
      Search : Dirs.Search_Type;
      Item   : Dirs.Directory_Entry_Type;
      N      : Natural := 0;
   begin
      Dirs.Start_Search
        (Search, Path, "*",
         Filter => [Dirs.Ordinary_File => True, others => False]);
      while Dirs.More_Entries (Search) loop
         Dirs.Get_Next_Entry (Search, Item);
         N := N + 1;
      end loop;
      Dirs.End_Search (Search);
      return N;
   end Count_Files;

   function Only_File (Path : String) return String is
      Search : Dirs.Search_Type;
      Item   : Dirs.Directory_Entry_Type;
      Full   : String (1 .. 4096);
      Len    : Natural := 0;
   begin
      Dirs.Start_Search
        (Search, Path, "*",
         Filter => [Dirs.Ordinary_File => True, others => False]);
      while Dirs.More_Entries (Search) loop
         Dirs.Get_Next_Entry (Search, Item);
         declare
            F : constant String := Dirs.Full_Name (Item);
         begin
            Len := F'Length;
            Full (1 .. Len) := F;
         end;
      end loop;
      Dirs.End_Search (Search);
      return Full (1 .. Len);
   end Only_File;

   procedure Overwrite (Path, Content : String) is
      use Ada.Streams;
      F   : Sio.File_Type;
      Buf : Stream_Element_Array (1 .. Content'Length);
   begin
      for I in Content'Range loop
         Buf (Stream_Element_Offset (I - Content'First + 1)) :=
           Stream_Element (Character'Pos (Content (I)));
      end loop;
      Sio.Create (F, Sio.Out_File, Path, Form => "shared=no");
      Sio.Write (F, Buf);
      Sio.Close (F);
   end Overwrite;

   --  Read the low permission bits (st_mode & 0777) of Path via POSIX stat(2),
   --  to assert a spool file was created owner-only 0600. POSIX / this
   --  environment: on x86-64 Linux glibc, struct stat is 144 bytes and st_mode
   --  (a 4-byte mode_t) sits at byte offset 24. A non-POSIX host test would bind
   --  its own permission reader; the property under test -- 0600 at creation --
   --  is what matters.
   Stat_Size : constant := 144;
   type Byte_Buffer is array (0 .. Stat_Size - 1) of Interfaces.C.unsigned_char;

   function C_Stat
     (Path : Interfaces.C.char_array; Buf : System.Address)
      return Interfaces.C.int
     with Import, Convention => C, External_Name => "stat";

   function File_Mode (Path : String) return Natural is
      use type Interfaces.C.int;
      Buf  : aliased Byte_Buffer := [others => 0];
      Rc   : Interfaces.C.int;
      Mode : Natural := 0;
   begin
      Rc := C_Stat (Interfaces.C.To_C (Path), Buf'Address);
      Assert (Rc = 0, "stat succeeds on the spool file");
      --  st_mode is 4 bytes little-endian at offset 24.
      for I in reverse 24 .. 27 loop
         Mode := Mode * 256 + Natural (Buf (I));
      end loop;
      return Mode mod 8#1000#;   --  st_mode & 0777
   end File_Mode;

   ---------------------------------------------------------------------------
   --  Small builder helpers
   ---------------------------------------------------------------------------

   function Hmbox (S : String) return A.Header_Mailbox is
     (A.Value (A.Parse_Header_Mailbox (S)));
   function Haddr (S : String) return A.Header_Address is
     (A.From_Mailbox (Hmbox (S)));
   function From1 (S : String) return H.Mailbox_List is
     (H.Append (H.Empty_Mailbox_List, Hmbox (S)));

   function Ok_Tree (R : MIME.Build_Result) return MIME.Mime_Tree is
   begin
      Assert (MIME.Is_Success (R), "tree build ok");
      return MIME.Value (R);
   end Ok_Tree;

   --  A body long enough to exercise the memory-then-file spill threshold.
   Body_Text : aliased constant Octet_Array :=
     PS.Bytes ("The quick brown fox jumps over the lazy dog, repeatedly, so "
               & "that this message body is comfortably larger than a small "
               & "in-memory spool threshold and forces a spill to disk.");

   --  Build + finalize a text/plain message and its plan. Src_H must outlive
   --  the returned message (it references the body octets).
   procedure Build_Message
     (Src_H : aliased in out Mem.Memory_Source;
      Msg   : out M.Finalized_Message;
      Plan  : out Ser.Serialization_Plan)
   is
      Root  : constant MIME.Mime_Tree :=
        Ok_Tree (MIME.Make_Discrete
                   (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access));
      B     : M.Message_Builder := M.New_Builder;
      O     : M.Build_Outcome;
      Clock : Fixed_Clock :=
        (D => H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      PO    : Ser.Plan_Outcome;
   begin
      M.Set_From (B, From1 ("alice@example.com"));
      M.Add_To (B, Haddr ("bob@example.com"), O);
      M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Spooled")));
      M.Set_Date (B, H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      M.Set_Message_Id (B, H.Value (H.Make_Message_Id ("fixed", "example.com")));
      M.Set_Mime_Root (B, Root);
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");

      PO := Ser.Plan (Msg);
      Assert (Ser.Is_Success (PO), "plan ok");
      Plan := Ser.Value (PO);
   end Build_Message;

   --  The reference serialization (byte-for-byte) via an in-memory sink.
   function Reference_Bytes
     (Msg : M.Finalized_Message; Plan : Ser.Serialization_Plan) return String
   is
      Buf : aliased Octet_Array := [1 .. 65_536 => 0];
      MSk : Sinks.Memory_Sink (Buf'Access);
      O   : Ser.Serialize_Outcome;
   begin
      Ser.Serialize (Msg, Plan, MSk, Ser.Default_Context, O);
      Assert (Ser.Is_Success (O), "reference serialize ok");
      return Sinks.To_String (MSk);
   end Reference_Bytes;

   --  Open a sealed source and read it to exhaustion through a small buffer.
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
         Assert (Guard < 1_000_000, "SRC-002: bounded read loop terminates");
         Src.Read (Chunk, Last, St);
         exit when St /= MS.Data_Available;
         Assert (Last >= Chunk'First, "SRC-002: >= 1 octet on Data_Available");
         for I in Chunk'First .. Last loop
            N := N + 1;
            Acc (N) := Character'Val (Natural (Chunk (I)));
         end loop;
      end loop;
      Assert (St = MS.End_Of_Data, "drain ends with End_Of_Data");
      Src.Close;
      return Acc (1 .. N);
   end Drain;

   ---------------------------------------------------------------------------
   --  SEAL-001 / SPOOL-MEM-001: memory-only round-trip, byte-identical twice,
   --  exact size, repeatable capability.
   ---------------------------------------------------------------------------

   procedure Test_Memory_Seal (T : in out Fixture) is
      pragma Unreferenced (T);
      Src_H : aliased Mem.Memory_Source (Body_Text'Access);
      Msg   : M.Finalized_Message;
      Plan  : Ser.Serialization_Plan;
      Rand  : Counter_Random;
      SM    : Sp.Sealed_Message;
      O     : Sp.Seal_Outcome;
   begin
      Build_Message (Src_H, Msg, Plan);
      declare
         Ref  : constant String := Reference_Bytes (Msg, Plan);
         Caps : MS.Source_Capabilities;
      begin
         Sp.Seal (Msg, Plan, Sp.Memory_Spool, Rand, Sealed => SM, Outcome => O);
         Assert (Sp.Is_Success (O), "memory seal succeeds");
         Assert (Sp.Is_Sealed (SM), "store is sealed");
         Assert (not Sp.Is_File_Backed (SM), "memory backend stays in memory");
         Assert (Sp.Sealed_Size (SM) = Octet_Count (Ref'Length),
                 "sealed size equals serialized length");
         Assert (Sp.Bytes_Sealed (O) = Octet_Count (Ref'Length),
                 "outcome reports the sealed byte count");

         Caps := SM.Capabilities;
         Assert (Caps.Repeatability = Random_Access, "sealed is random-access");
         Assert (Caps.Stability = MS.Stable, "sealed is stable");
         Assert (Caps.Size.Determinacy = Exact
                 and then Caps.Size.Value = Octet_Count (Ref'Length),
                 "sealed declares exact size");
         Assert (MS.Is_Seekable (SM), "sealed is seekable");

         --  SER-004: read twice, byte-identical, no re-serialization.
         Assert (Drain (SM) = Ref, "first read is byte-identical");
         Assert (Drain (SM, 3) = Ref, "second read is byte-identical");
      end;
   end Test_Memory_Seal;

   ---------------------------------------------------------------------------
   --  SPOOL-SPILL-001: memory-then-file transition at the threshold; a small
   --  threshold spills to a file, a large one stays in memory; both read back
   --  byte-identical.
   ---------------------------------------------------------------------------

   procedure Test_Spill_Transition (T : in out Fixture) is
      pragma Unreferenced (T);
      Dir   : constant String := Gen_Dir & "/spool_spill";
      Src_H : aliased Mem.Memory_Source (Body_Text'Access);
      Msg   : M.Finalized_Message;
      Plan  : Ser.Serialization_Plan;
      Rand  : Counter_Random;
   begin
      Fresh_Dir (Dir);
      Build_Message (Src_H, Msg, Plan);
      declare
         Ref : constant String := Reference_Bytes (Msg, Plan);
         SM1 : Sp.Sealed_Message;
         SM2 : Sp.Sealed_Message;
         O   : Sp.Seal_Outcome;
      begin
         Assert (Ref'Length > 64, "reference is large enough to spill");

         --  Small threshold: spill to a file.
         Sp.Seal (Msg, Plan, Sp.Memory_Then_File_Spool (Dir, Threshold => 32),
                  Rand, Sealed => SM1, Outcome => O);
         Assert (Sp.Is_Success (O), "spill seal succeeds");
         Assert (Sp.Is_File_Backed (SM1), "small threshold spills to a file");
         Assert (Count_Files (Dir) = 1, "exactly one spool file after spill");
         Assert (Drain (SM1) = Ref, "spilled spool reads back byte-identical");
         Assert (Sp.Sealed_Size (SM1) = Octet_Count (Ref'Length),
                 "spilled spool has the exact size");

         --  Large threshold: stay in memory.
         Sp.Seal (Msg, Plan,
                  Sp.Memory_Then_File_Spool (Dir, Threshold => 1_000_000),
                  Rand, Sealed => SM2, Outcome => O);
         Assert (Sp.Is_Success (O), "in-memory seal succeeds");
         Assert (not Sp.Is_File_Backed (SM2), "large threshold stays in memory");
         Assert (Drain (SM2) = Ref, "in-memory spool reads back byte-identical");
      end;
      Assert (Count_Files (Dir) = 0, "spool files cleaned up after finalize");
   end Test_Spill_Transition;

   ---------------------------------------------------------------------------
   --  SPOOL-FILE-001: file spool created with truly-atomic exclusive creation
   --  (a POSIX O_EXCL open; a second create at a forced name fails EEXIST with no
   --  clobber -- no TOCTOU precheck) and cleaned up after finalize.
   ---------------------------------------------------------------------------

   procedure Test_File_Exclusive (T : in out Fixture) is
      pragma Unreferenced (T);
      Dir   : constant String := Gen_Dir & "/spool_excl";
      Src_H : aliased Mem.Memory_Source (Body_Text'Access);
      Msg   : M.Finalized_Message;
      Plan  : Ser.Serialization_Plan;
      Rand  : Fixed_Random;  --  same forced name every seal
   begin
      Fresh_Dir (Dir);
      Build_Message (Src_H, Msg, Plan);
      declare
         SM1 : Sp.Sealed_Message;
         SM2 : Sp.Sealed_Message;
         O1  : Sp.Seal_Outcome;
         O2  : Sp.Seal_Outcome;
      begin
         Sp.Seal (Msg, Plan, Sp.File_Spool (Dir), Rand,
                  Sealed => SM1, Outcome => O1);
         Assert (Sp.Is_Success (O1), "first file seal succeeds");
         Assert (Sp.Is_File_Backed (SM1), "file backend is file-backed");
         Assert (Count_Files (Dir) = 1, "one spool file exists");

         --  Second seal forces the SAME name while the first file still exists:
         --  the atomic O_EXCL open must refuse it (EEXIST, no clobber).
         Sp.Seal (Msg, Plan, Sp.File_Spool (Dir), Rand,
                  Sealed => SM2, Outcome => O2);
         Assert (not Sp.Is_Success (O2), "exclusive create refuses a forced name");
         Assert (Smtplib.Errors.Message_Key (Sp.Error (O2))
                 = "smtplib.spooling.already-exists",
                 "forced-name collision reports the already-exists error");
         Assert (Count_Files (Dir) = 1, "the existing spool file was not clobbered");
      end;
      Assert (Count_Files (Dir) = 0, "spool files unlinked after finalize");
   end Test_File_Exclusive;

   ---------------------------------------------------------------------------
   --  SPOOL-PERM-001: a freshly created spool file has owner-only 0600
   --  permissions, set atomically at creation by the POSIX secure-create open.
   ---------------------------------------------------------------------------

   procedure Test_File_Permissions (T : in out Fixture) is
      pragma Unreferenced (T);
      Dir   : constant String := Gen_Dir & "/spool_perms";
      Src_H : aliased Mem.Memory_Source (Body_Text'Access);
      Msg   : M.Finalized_Message;
      Plan  : Ser.Serialization_Plan;
      Rand  : Counter_Random;
   begin
      Fresh_Dir (Dir);
      Build_Message (Src_H, Msg, Plan);
      declare
         SM : Sp.Sealed_Message;
         O  : Sp.Seal_Outcome;
      begin
         Sp.Seal (Msg, Plan, Sp.File_Spool (Dir), Rand,
                  Sealed => SM, Outcome => O);
         Assert (Sp.Is_Success (O), "file seal succeeds");
         Assert (Sp.Is_File_Backed (SM), "the spool is file-backed");
         Assert (Count_Files (Dir) = 1, "exactly one spool file exists");
         Assert (File_Mode (Only_File (Dir)) = 8#600#,
                 "SPOOL-PERM-001: the spool file is owner-only 0600 at creation");
      end;
      Assert (Count_Files (Dir) = 0, "the spool file was unlinked after finalize");
   end Test_File_Permissions;

   ---------------------------------------------------------------------------
   --  SPOOL-NAME-001: two seals with the injected random yield DIFFERENT spool
   --  names (both files coexist -> unpredictable, non-colliding names).
   ---------------------------------------------------------------------------

   procedure Test_Unpredictable_Names (T : in out Fixture) is
      pragma Unreferenced (T);
      Dir   : constant String := Gen_Dir & "/spool_names";
      Src_H : aliased Mem.Memory_Source (Body_Text'Access);
      Msg   : M.Finalized_Message;
      Plan  : Ser.Serialization_Plan;
      Rand  : Counter_Random;  --  a different name each seal
   begin
      Fresh_Dir (Dir);
      Build_Message (Src_H, Msg, Plan);
      declare
         SM1 : Sp.Sealed_Message;
         SM2 : Sp.Sealed_Message;
         O   : Sp.Seal_Outcome;
      begin
         Sp.Seal (Msg, Plan, Sp.File_Spool (Dir), Rand,
                  Sealed => SM1, Outcome => O);
         Assert (Sp.Is_Success (O), "first named seal succeeds");
         Sp.Seal (Msg, Plan, Sp.File_Spool (Dir), Rand,
                  Sealed => SM2, Outcome => O);
         Assert (Sp.Is_Success (O), "second named seal succeeds");
         Assert (Count_Files (Dir) = 2,
                 "two distinct spool files coexist (names differ)");
      end;
      Assert (Count_Files (Dir) = 0, "both spool files cleaned up");
   end Test_Unpredictable_Names;

   ---------------------------------------------------------------------------
   --  SPOOL-LIMIT-001: over Max_Total_Spool_Size -> bounded failure, and a
   --  file backend leaves no partial spool file (SPOOL-FAIL cleanup on error).
   ---------------------------------------------------------------------------

   procedure Test_Over_Limit (T : in out Fixture) is
      pragma Unreferenced (T);
      Dir   : constant String := Gen_Dir & "/spool_limit";
      Src_H : aliased Mem.Memory_Source (Body_Text'Access);
      Msg   : M.Finalized_Message;
      Plan  : Ser.Serialization_Plan;
      Rand  : Counter_Random;
      Tight : Lim.Resource_Limits := Lim.Normal_Submission_Defaults;
   begin
      Fresh_Dir (Dir);
      Build_Message (Src_H, Msg, Plan);
      Tight.Max_Total_Spool_Size := 8;   --  smaller than the message
      declare
         SM_M : Sp.Sealed_Message;
         SM_F : Sp.Sealed_Message;
         O    : Sp.Seal_Outcome;
      begin
         --  Memory backend: over the total bound -> bounded failure.
         Sp.Seal (Msg, Plan, Sp.Memory_Spool (Tight), Rand,
                  Sealed => SM_M, Outcome => O);
         Assert (not Sp.Is_Success (O), "over-limit memory seal fails");
         Assert (Smtplib.Errors.Message_Key (Sp.Error (O))
                 = "smtplib.spooling.over-limit",
                 "reports an over-limit error");
         Assert (not Sp.Is_Sealed (SM_M), "an over-limit store is not sealed");

         --  File backend: the eagerly created file must be unlinked on failure.
         Sp.Seal (Msg, Plan, Sp.File_Spool (Dir, Tight), Rand,
                  Sealed => SM_F, Outcome => O);
         Assert (not Sp.Is_Success (O), "over-limit file seal fails");
         Assert (Count_Files (Dir) = 0,
                 "no partial spool file leaks on a failed seal");
      end;
   end Test_Over_Limit;

   ---------------------------------------------------------------------------
   --  SPOOL-INT-001: the injected integrity seam detects a tampered spool.
   ---------------------------------------------------------------------------

   procedure Test_Integrity (T : in out Fixture) is
      pragma Unreferenced (T);
      Dir   : constant String := Gen_Dir & "/spool_integrity";
      Src_H : aliased Mem.Memory_Source (Body_Text'Access);
      Msg   : M.Finalized_Message;
      Plan  : Ser.Serialization_Plan;
      Rand  : Counter_Random;
   begin
      Fresh_Dir (Dir);
      Build_Message (Src_H, Msg, Plan);
      declare
         Seal_Dg : aliased Fnv_Digest;
         Ver_Dg  : Fnv_Digest;
         Tam_Dg  : Fnv_Digest;
         SM      : Sp.Sealed_Message;
         O       : Sp.Seal_Outcome;
         OK1     : Boolean;
         OK2     : Boolean;
         Path    : String (1 .. 4096);
         Len     : Natural := 0;
      begin
         Sp.Seal (Msg, Plan, Sp.File_Spool (Dir), Rand,
                  Digest => Seal_Dg'Unchecked_Access, Sealed => SM, Outcome => O);
         Assert (Sp.Is_Success (O), "seal with digest succeeds");
         Assert (Sp.Integrity_Enabled (SM), "integrity digest captured");

         --  A fresh digest of the same algorithm agrees with the stored value.
         Sp.Verify_Integrity (SM, Ver_Dg, OK1);
         Assert (OK1, "untampered spool verifies");

         --  Tamper with the spool file on disk, then verify again.
         declare
            F : constant String := Only_File (Dir);
         begin
            Len := F'Length;
            Path (1 .. Len) := F;
         end;
         Overwrite (Path (1 .. Len),
                    "TAMPERED CONTENT that differs from the sealed message");
         Sp.Verify_Integrity (SM, Tam_Dg, OK2);
         Assert (not OK2, "a tampered spool fails integrity verification");
      end;
   end Test_Integrity;

   ---------------------------------------------------------------------------
   --  SPOOL-POLICY-001: spooling is disabled unless an explicitly permitted
   --  policy is supplied; the default No_Spooling policy is refused.
   ---------------------------------------------------------------------------

   procedure Test_Not_Permitted (T : in out Fixture) is
      pragma Unreferenced (T);
      Src_H : aliased Mem.Memory_Source (Body_Text'Access);
      Msg   : M.Finalized_Message;
      Plan  : Ser.Serialization_Plan;
      Rand  : Counter_Random;
      SM    : Sp.Sealed_Message;
      O     : Sp.Seal_Outcome;
   begin
      Build_Message (Src_H, Msg, Plan);
      Assert (not Sp.Is_Permitted (Sp.No_Spooling),
              "the default policy does not permit spooling");
      Assert (Sp.Is_Permitted (Sp.Memory_Spool), "a built policy is permitted");
      Assert (Sp.Backend (Sp.No_Spooling) = Sp.Memory_Then_File,
              "the default backend is memory-then-file");

      Sp.Seal (Msg, Plan, Sp.No_Spooling, Rand, Sealed => SM, Outcome => O);
      Assert (not Sp.Is_Success (O), "an unpermitted policy is refused");
      Assert (Smtplib.Errors.Message_Key (Sp.Error (O))
              = "smtplib.spooling.not-permitted",
              "reports a not-permitted error");
   end Test_Not_Permitted;

   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test (Caller.Create
        ("SEAL-001/SPOOL-MEM-001: memory-only seal, byte-identical + exact size",
         Test_Memory_Seal'Access));
      Suite.Add_Test (Caller.Create
        ("SPOOL-SPILL-001: memory-then-file transition at the threshold",
         Test_Spill_Transition'Access));
      Suite.Add_Test (Caller.Create
        ("SPOOL-FILE-001: file spool exclusive create + cleanup",
         Test_File_Exclusive'Access));
      Suite.Add_Test (Caller.Create
        ("SPOOL-PERM-001: spool file is owner-only 0600 at creation",
         Test_File_Permissions'Access));
      Suite.Add_Test (Caller.Create
        ("SPOOL-NAME-001: unpredictable, non-colliding spool names",
         Test_Unpredictable_Names'Access));
      Suite.Add_Test (Caller.Create
        ("SPOOL-LIMIT-001: over Max_Total spool -> bounded failure, no leak",
         Test_Over_Limit'Access));
      Suite.Add_Test (Caller.Create
        ("SPOOL-INT-001: integrity seam detects a tampered spool",
         Test_Integrity'Access));
      Suite.Add_Test (Caller.Create
        ("SPOOL-POLICY-001: spooling disabled unless a permitted policy",
         Test_Not_Permitted'Access));
   end Add_Tests;

end Spooling_Tests;
