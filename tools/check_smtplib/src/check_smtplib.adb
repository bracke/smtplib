with Ada.Command_Line;
with Ada.Characters.Handling;
with Ada.Containers.Ordered_Sets;
with Ada.Containers.Vectors;
with Ada.Directories;
with Ada.Streams;
with Ada.Strings.Unbounded;
with Ada.Text_IO;

with GNAT.OS_Lib;

with CryptoLib.Hashes;

with Project_Tools.Files;
with Project_Tools.Processes;
with Project_Tools.Release_Checks;

--  Release and dependency-boundary guard for the smtplib core. Written entirely
--  in Ada (no shell / python / make; it invokes only `alr` and, for --prove,
--  `gnatprove`, and hashes through cryptolib -- never openssl/base64/sha256sum).
--  The boundary audit scans the core sources directly. The smtplib core (src/)
--  is a low-level, layered SMTP/MIME library -- it must never reach up into the
--  application stack (Web/Identity/Jobs/...) and its general sources must not
--  leak a host or backend transport concern (sockets/AWS/filesystem). Those live
--  only in the dedicated backend/internal units.
--
--  Modes (mutually exclusive producers first; then the gate):
--    --manifest                print the deterministic source manifest to stdout
--    --write-manifest          (re)write docs/release/MANIFEST.sha256
--    --propose-golden-update   write fixtures/golden.sha256.proposed + a diff
--    --accept-golden-update    promote current golden checksums into golden.sha256
--    (default)   required-surface + dependency-boundary + invariant-registry
--                consistency (well-formedness AND every enforced invariant is
--                referenced by >=1 existing test ID, with stale references flagged)
--                + fixture-provenance audit
--    --verify-golden   additionally verify the byte-exact golden fixtures against
--                the golden.sha256 manifest (also run inside --release)
--    --verify-manifest additionally verify the source tree against the committed
--                docs/release/MANIFEST.sha256
--    --release   the full gate: default checks + golden verify + build the
--                library, build/run the tests and the examples
--    --prove     run the GNATprove proof gate (spark_smtplib.gpr, level 2);
--                opt-in and independent of --release so the day-to-day gate never
--                depends on the SPARK toolchain being installed.
procedure Check_Smtplib is

   use Ada.Text_IO;
   use Ada.Strings.Unbounded;
   package Files renames Project_Tools.Files;
   package Proc renames Project_Tools.Processes;

   Errors : Natural := 0;

   procedure Fail (Message : String) is
   begin
      Errors := Errors + 1;
      Put_Line (Standard_Error, "error: " & Message);
   end Fail;

   function Root return String is
      Current : constant String := Ada.Directories.Current_Directory;
      Found   : constant String := Files.Find_Root_Upward (Current, "smtplib.gpr");
   begin
      if Found = "" then
         Put_Line (Standard_Error, "smtplib root not found from " & Current);
         Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
         raise Program_Error;
      end if;
      return Found;
   end Root;

   The_Root : constant String := Root;

   Golden_Manifest_Rel  : constant String :=
     "smtplib_tests/tests/fixtures/golden.sha256";
   Golden_Proposed_Rel  : constant String :=
     "smtplib_tests/tests/fixtures/golden.sha256.proposed";
   Golden_Dir_Rel       : constant String :=
     "smtplib_tests/tests/fixtures/mime";
   Source_Manifest_Rel  : constant String := "docs/release/MANIFEST.sha256";

   procedure Need_File (Relative : String) is
   begin
      if not Files.File_Exists (The_Root & "/" & Relative) then
         Fail ("missing required file: " & Relative);
      end if;
   end Need_File;

   procedure Need_Directory (Relative : String) is
   begin
      if not Files.Directory_Exists (The_Root & "/" & Relative) then
         Fail ("missing required directory: " & Relative);
      end if;
   end Need_Directory;

   function Run
     (Label   : String;
      Dir     : String;
      Program : String;
      Args    : GNAT.OS_Lib.Argument_List) return Boolean
   is
      Status : Integer;
   begin
      if Program = "" then
         Fail (Label & ": program not found");
         return False;
      end if;
      Status :=
        Proc.Run_Status
          (Label => Label, Dir => Dir, Program => Program, Args => Args);
      if Status /= 0 then
         Fail (Label & " failed (status" & Integer'Image (Status) & ")");
         return False;
      end if;
      return True;
   end Run;

   Ignored : Boolean;
   pragma Unreferenced (Ignored);

   ---------------------------------------------------------------------------
   --  Cryptographic hashing through cryptolib (SHA-256), for the golden and
   --  source manifests. No external hashing utility is ever invoked.
   ---------------------------------------------------------------------------

   function Sha256_Hex (Content : String) return String is
      use type Ada.Streams.Stream_Element_Offset;
      Data   : Ada.Streams.Stream_Element_Array
        (1 .. Ada.Streams.Stream_Element_Offset (Content'Length));
      Digest : CryptoLib.Hashes.SHA256_Digest;
      Hex    : constant String := "0123456789abcdef";
      Out_S  : String (1 .. 64);
   begin
      for I in Content'Range loop
         Data (Ada.Streams.Stream_Element_Offset (I - Content'First) + 1) :=
           Ada.Streams.Stream_Element (Character'Pos (Content (I)));
      end loop;
      Digest := CryptoLib.Hashes.SHA256 (Data);
      for I in Digest'Range loop
         declare
            B : constant Natural := Natural (Digest (I));
            P : constant Positive := Natural (I - Digest'First) * 2 + 1;
         begin
            Out_S (P)     := Hex (Hex'First + B / 16);
            Out_S (P + 1) := Hex (Hex'First + B mod 16);
         end;
      end loop;
      return Out_S;
   end Sha256_Hex;

   function Sha256_File (Absolute : String) return String is
   begin
      return Sha256_Hex (Files.Read_Raw_File (Absolute));
   end Sha256_File;

   ---------------------------------------------------------------------------
   --  Manifest rows: a sorted (relpath, sha256) list, rendered deterministically.
   ---------------------------------------------------------------------------

   type Manifest_Row is record
      Rel  : Unbounded_String;
      Hash : String (1 .. 64);
   end record;

   package Row_Vectors is new Ada.Containers.Vectors (Positive, Manifest_Row);

   function Row_Less (L, R : Manifest_Row) return Boolean is (L.Rel < R.Rel);

   package Row_Sorting is new Row_Vectors.Generic_Sorting ("<" => Row_Less);

   function Relative_To_Root (Absolute : String) return String is
      Prefix : constant String := The_Root & "/";
   begin
      if Absolute'Length > Prefix'Length
        and then Absolute (Absolute'First .. Absolute'First + Prefix'Length - 1)
                 = Prefix
      then
         return Absolute (Absolute'First + Prefix'Length .. Absolute'Last);
      end if;
      return Absolute;
   end Relative_To_Root;

   --  Collect and hash every ordinary file under Abs_Dir whose simple name
   --  matches Pattern, skipping subdirectories named in Skip, returning the rows
   --  sorted by relative path.
   function Collect_Rows
     (Abs_Dir : String;
      Pattern : String;
      Skip    : Files.Name_List := [1 .. 0 => <>]) return Row_Vectors.Vector
   is
      Paths : constant Files.Path_List :=
        Files.List_Tree (Abs_Dir, Pattern, Skip);
      Rows  : Row_Vectors.Vector;
   begin
      for P of Paths loop
         declare
            Absolute : constant String := To_String (P);
            Rel      : constant String := Relative_To_Root (Absolute);
         begin
            if Rel /= Source_Manifest_Rel
              and then Rel /= Golden_Proposed_Rel
            then
               Rows.Append
                 (Manifest_Row'
                    (Rel  => To_Unbounded_String (Rel),
                     Hash => Sha256_File (Absolute)));
            end if;
         end;
      end loop;
      Row_Sorting.Sort (Rows);
      return Rows;
   end Collect_Rows;

   function Render (Rows : Row_Vectors.Vector; Header : String) return String is
      Buf : Unbounded_String;
   begin
      Append (Buf, Header);
      for R of Rows loop
         Append (Buf, R.Hash & "  " & To_String (R.Rel) & "" & ASCII.LF);
      end loop;
      return To_String (Buf);
   end Render;

   --  Parse a rendered manifest back into rows (ignoring '#' comments / blanks).
   function Parse_Manifest (Text : String) return Row_Vectors.Vector is
      Rows  : Row_Vectors.Vector;
      Start : Integer := Text'First;

      procedure Handle (Line : String) is
      begin
         if Line'Length = 0 or else Line (Line'First) = '#' then
            return;
         end if;
         if Line'Length >= 67
           and then Line (Line'First + 64) = ' '
           and then Line (Line'First + 65) = ' '
         then
            Rows.Append
              (Manifest_Row'
                 (Rel  => To_Unbounded_String
                            (Line (Line'First + 66 .. Line'Last)),
                  Hash => Line (Line'First .. Line'First + 63)));
         end if;
      end Handle;
   begin
      for I in Text'Range loop
         if Text (I) = ASCII.LF then
            Handle (Text (Start .. I - 1));
            Start := I + 1;
         end if;
      end loop;
      if Start <= Text'Last then
         Handle (Text (Start .. Text'Last));
      end if;
      return Rows;
   end Parse_Manifest;

   function Find_Hash
     (Rows : Row_Vectors.Vector; Rel : Unbounded_String; Hash : out String)
      return Boolean is
   begin
      for R of Rows loop
         if R.Rel = Rel then
            Hash := R.Hash;
            return True;
         end if;
      end loop;
      return False;
   end Find_Hash;

   ---------------------------------------------------------------------------
   --  Source manifest (spec 61): a sorted list of the tracked source files with
   --  their cryptolib SHA-256 checksums. Deterministic: sorted by path, no
   --  timestamps, no paths outside the repo. Build/generated directories are
   --  skipped, as is the manifest file itself.
   ---------------------------------------------------------------------------

   function Source_Manifest_Text return String is
      Skip : constant Files.Name_List :=
        [To_Unbounded_String (".git"),
         To_Unbounded_String ("obj"),
         To_Unbounded_String ("lib"),
         To_Unbounded_String ("bin"),
         To_Unbounded_String ("config"),
         To_Unbounded_String ("alire"),
         To_Unbounded_String ("generated")];
      Rows : constant Row_Vectors.Vector := Collect_Rows (The_Root, "*", Skip);
      Head : constant String :=
        "# smtplib source manifest -- SHA-256 (cryptolib), sorted by path."
        & ASCII.LF
        & "# Deterministic: no timestamps, no absolute paths. Regenerate with"
        & ASCII.LF
        & "#   cd tools/check_smtplib && ./bin/check_smtplib --write-manifest"
        & ASCII.LF
        & "# Verify with: ./bin/check_smtplib --verify-manifest" & ASCII.LF
        & "# files:" & Natural'Image (Natural (Rows.Length)) & ASCII.LF;
   begin
      return Render (Rows, Head);
   end Source_Manifest_Text;

   procedure Do_Print_Manifest is
   begin
      Put (Source_Manifest_Text);
   end Do_Print_Manifest;

   procedure Do_Write_Manifest is
      Text : constant String := Source_Manifest_Text;
   begin
      Files.Write_Raw_File (The_Root & "/" & Source_Manifest_Rel, Text);
      Put_Line ("wrote " & Source_Manifest_Rel);
   end Do_Write_Manifest;

   procedure Check_Verify_Manifest is
      Path : constant String := The_Root & "/" & Source_Manifest_Rel;
   begin
      if not Files.File_Exists (Path) then
         Fail ("missing source manifest: " & Source_Manifest_Rel
               & " (run --write-manifest)");
         return;
      end if;
      if Files.Read_Raw_File (Path) /= Source_Manifest_Text then
         Fail ("source manifest is stale: " & Source_Manifest_Rel
               & " no longer matches the tree (run --write-manifest)");
      end if;
   end Check_Verify_Manifest;

   ---------------------------------------------------------------------------
   --  Golden-fixture workflow (spec 55): the byte-exact serializer golden
   --  outputs (fixtures/mime/*.eml) are verified against golden.sha256; a
   --  regeneration is an explicit accept, never a silent auto-regen.
   ---------------------------------------------------------------------------

   function Golden_Rows return Row_Vectors.Vector is
   begin
      return Collect_Rows (The_Root & "/" & Golden_Dir_Rel, "*.eml");
   end Golden_Rows;

   function Golden_Header return String is
     ("# smtplib golden-fixture checksums -- SHA-256 (cryptolib)." & ASCII.LF
      & "# Byte-exact serializer outputs. NEVER auto-regenerated: an intended"
      & ASCII.LF
      & "# change is an explicit `check_smtplib --accept-golden-update`."
      & ASCII.LF);

   procedure Check_Verify_Golden is
      Path    : constant String := The_Root & "/" & Golden_Manifest_Rel;
      Current : constant Row_Vectors.Vector := Golden_Rows;
      Committed : Row_Vectors.Vector;
      H       : String (1 .. 64);
   begin
      if not Files.File_Exists (Path) then
         Fail ("missing golden manifest: " & Golden_Manifest_Rel
               & " (run --accept-golden-update)");
         return;
      end if;
      Committed := Parse_Manifest (Files.Read_Raw_File (Path));
      for R of Committed loop
         if not Find_Hash (Current, R.Rel, H) then
            Fail ("golden fixture recorded but missing: " & To_String (R.Rel));
         elsif H /= R.Hash then
            Fail ("golden fixture changed (needs explicit accept-golden-update): "
                  & To_String (R.Rel));
         end if;
      end loop;
      for R of Current loop
         if not Find_Hash (Committed, R.Rel, H) then
            Fail ("new golden fixture not recorded (run accept-golden-update): "
                  & To_String (R.Rel));
         end if;
      end loop;
   end Check_Verify_Golden;

   procedure Do_Propose_Golden is
      Current   : constant Row_Vectors.Vector := Golden_Rows;
      Committed : Row_Vectors.Vector;
      Path      : constant String := The_Root & "/" & Golden_Manifest_Rel;
      H         : String (1 .. 64);
      Changes   : Natural := 0;
   begin
      Files.Write_Raw_File
        (The_Root & "/" & Golden_Proposed_Rel, Render (Current, Golden_Header));
      Put_Line ("wrote " & Golden_Proposed_Rel);
      if Files.File_Exists (Path) then
         Committed := Parse_Manifest (Files.Read_Raw_File (Path));
      end if;
      for R of Current loop
         if not Find_Hash (Committed, R.Rel, H) then
            Put_Line ("  + " & To_String (R.Rel) & " (new)");
            Changes := Changes + 1;
         elsif H /= R.Hash then
            Put_Line ("  ~ " & To_String (R.Rel) & " (changed)");
            Changes := Changes + 1;
         end if;
      end loop;
      for R of Committed loop
         if not Find_Hash (Current, R.Rel, H) then
            Put_Line ("  - " & To_String (R.Rel) & " (removed)");
            Changes := Changes + 1;
         end if;
      end loop;
      if Changes = 0 then
         Put_Line ("  (no changes; golden.sha256 already current)");
      else
         Put_Line ("review the diff, then --accept-golden-update to promote.");
      end if;
   end Do_Propose_Golden;

   procedure Do_Accept_Golden is
   begin
      Files.Write_Raw_File
        (The_Root & "/" & Golden_Manifest_Rel,
         Render (Golden_Rows, Golden_Header));
      Files.Delete_File_If_Present (The_Root & "/" & Golden_Proposed_Rel);
      Put_Line ("accepted: wrote " & Golden_Manifest_Rel);
   end Do_Accept_Golden;

   ---------------------------------------------------------------------------
   --  Test-ID corpus: every GROUP-NNN token used in a test-case name or comment
   --  across smtplib_tests/src. Used to flag stale invariant-registry references
   --  and to require that every enforced invariant is covered by a real test.
   ---------------------------------------------------------------------------

   package Id_Sets is new Ada.Containers.Ordered_Sets (Unbounded_String);
   Corpus : Id_Sets.Set;

   function Is_Id_Char (C : Character) return Boolean is
     (C in 'A' .. 'Z' or else C in '0' .. '9' or else C = '-');

   procedure Scan_For_Ids (Content : String) is
      I : Integer := Content'First;
   begin
      while I <= Content'Last loop
         if Is_Id_Char (Content (I))
           and then Content (I) in 'A' .. 'Z'
         then
            declare
               First    : constant Integer := I;
               Has_Dash : Boolean := False;
               No_Twin  : Boolean := True;
            begin
               while I <= Content'Last and then Is_Id_Char (Content (I)) loop
                  if Content (I) = '-' then
                     Has_Dash := True;
                     if I > First and then Content (I - 1) = '-' then
                        No_Twin := False;
                     end if;
                  end if;
                  I := I + 1;
               end loop;
               --  A well-formed ID token: starts with a letter, holds at least
               --  one interior '-', no '--', and does not end with '-'.
               if Has_Dash and then No_Twin
                 and then Content (I - 1) /= '-'
               then
                  Corpus.Include (To_Unbounded_String (Content (First .. I - 1)));
               end if;
            end;
         else
            I := I + 1;
         end if;
      end loop;
   end Scan_For_Ids;

   procedure Build_Corpus is
      Dir   : constant String := The_Root & "/smtplib_tests/src";
      Paths : constant Files.Path_List := Files.List_Tree (Dir, "*.ad*");
   begin
      for P of Paths loop
         Scan_For_Ids (Files.Read_Raw_File (To_String (P)));
      end loop;
   end Build_Corpus;

   ---------------------------------------------------------------------------
   --  The public surface the ecosystem is expected to keep, plus the release
   --  artifacts (acceptance matrix, golden + source manifests, fixture index).
   ---------------------------------------------------------------------------

   procedure Check_Surface is
   begin
      Need_Directory ("src");
      Need_Directory ("smtplib_tests");
      Need_Directory ("smtplib_examples");
      Need_Directory ("tools/check_smtplib");
      Need_Directory ("invariant-registry");
      Need_File ("alire.toml");
      Need_File ("smtplib.gpr");

      --  The GNATprove proof gate is a tracked release artifact.
      Need_File ("spark_smtplib.gpr");
      Need_File ("gnat.adc");

      --  Core keystone units.
      Need_File ("src/smtplib.ads");
      Need_File ("src/smtplib-errors.ads");
      Need_File ("src/smtplib-results.ads");
      Need_File ("src/smtplib-limits.ads");
      Need_File ("src/smtplib-addresses.ads");
      Need_File ("src/smtplib-envelopes.ads");
      Need_File ("src/smtplib-xtext.ads");
      Need_File ("src/smtplib-protocol_replies.ads");
      Need_File ("src/smtplib-capabilities.ads");
      Need_File ("src/smtplib-network.ads");
      Need_File ("src/smtplib-network-connections.ads");
      Need_File ("src/smtplib-network-clocks.ads");
      Need_File ("src/smtplib-diagnostics.ads");
      Need_File ("src/smtplib-extensions.ads");
      Need_File ("src/smtplib-unsafe.ads");
      Need_File ("src/smtplib-headers.ads");
      Need_File ("src/smtplib-headers-unsafe.ads");
      Need_File ("src/smtplib-message_sources.ads");
      Need_File ("src/smtplib-message_sources-files.ads");
      Need_File ("src/smtplib-message_sources-serialized.ads");
      Need_File ("src/smtplib-mime.ads");
      Need_File ("src/smtplib-messages.ads");
      Need_File ("src/smtplib-serialization.ads");
      Need_File ("src/smtplib-serialization-sinks.ads");
      Need_File ("src/smtplib-serialization-sinks-files.ads");
      Need_File ("src/smtplib-spooling.ads");
      Need_File ("src/smtplib-tls.ads");
      Need_File ("src/smtplib-tls-unsafe.ads");
      Need_File ("src/smtplib-tls-starttls.ads");
      Need_File ("src/smtplib-proxies.ads");
      Need_File ("src/smtplib-sessions.ads");
      Need_File ("src/smtplib-transactions.ads");
      Need_File ("src/smtplib-backends.ads");
      Need_File ("src/smtplib-backends-default_random.ads");
      Need_File ("src/smtplib-backends-default_network.ads");
      Need_File ("src/smtplib-configuration.ads");
      Need_File ("src/smtplib-submission.ads");
      Need_File ("src/smtplib-pools.ads");
      Need_File ("src/smtplib-async.ads");

      --  The invariant registry, the V1 acceptance matrix, and the release
      --  manifests are tracked release artifacts.
      Need_File ("docs/architecture/invariants.smtplib");
      Need_File ("docs/architecture/ACCEPTANCE.md");
      Need_File (Source_Manifest_Rel);
      Need_File (Golden_Manifest_Rel);
      Need_File ("smtplib_tests/tests/fixtures/README.md");
   end Check_Surface;

   ---------------------------------------------------------------------------
   --  Dependency-boundary audit (unchanged scope): the core is a low-level
   --  library; host/backend transport and application-stack concerns are
   --  confined to the exempted units.
   ---------------------------------------------------------------------------

   procedure Check_File (Full : String; Name : String) is
      File_Source_Unit : constant Boolean :=
        Name = "smtplib-message_sources-files.ads"
        or else Name = "smtplib-message_sources-files.adb"
        or else Name = "smtplib-serialization-sinks-files.ads"
        or else Name = "smtplib-serialization-sinks-files.adb"
        or else Name = "smtplib-spooling.ads"
        or else Name = "smtplib-spooling.adb"
        or else Name = "smtplib-configuration.adb";

      Network_Backend_Unit : constant Boolean :=
        Name = "smtplib-backends-default_network.ads"
        or else Name = "smtplib-backends-default_network.adb"
        or else Name = "smtplib-internal-network.ads"
        or else Name = "smtplib-internal-network.adb";

      procedure Forbid (Pkg : String) is
      begin
         if Files.File_Contains (Full, "with " & Pkg) then
            Fail (Name & ": forbidden core dependency 'with " & Pkg & "'");
         end if;
      end Forbid;

      procedure Forbid_Host_Io (Pkg : String) is
      begin
         if not File_Source_Unit then
            Forbid (Pkg);
         end if;
      end Forbid_Host_Io;

      procedure Forbid_Socket (Pkg : String) is
      begin
         if not Network_Backend_Unit then
            Forbid (Pkg);
         end if;
      end Forbid_Socket;
   begin
      Forbid ("Jobs");
      Forbid ("Database");
      Forbid ("Web");
      Forbid ("Webframework");
      Forbid ("Authorization");
      Forbid ("Identity");
      Forbid ("Tables");
      Forbid ("Forms");
      Forbid ("Validation");
      Forbid ("Navigation");
      Forbid ("Templates");
      Forbid_Socket ("GNAT.Sockets");
      Forbid ("AWS");
      Forbid_Host_Io ("Ada.Directories");
      Forbid_Host_Io ("Ada.Streams.Stream_IO");
      --  The POSIX secure-create primitive (Interfaces.C + GNAT.OS_Lib) is host
      --  I/O, permitted only in the isolated spool/file-source units exactly like
      --  the Stream_IO/Directories exemptions above, and forbidden everywhere else.
      Forbid_Host_Io ("Interfaces.C");
      Forbid_Host_Io ("GNAT.OS_Lib");
   end Check_File;

   procedure Check_Dependency_Boundary is
      Search : Ada.Directories.Search_Type;
      Item   : Ada.Directories.Directory_Entry_Type;
      Src    : constant String := The_Root & "/src";
   begin
      Ada.Directories.Start_Search
        (Search, Src, "*.ad*",
         Filter => [Ada.Directories.Ordinary_File => True, others => False]);
      while Ada.Directories.More_Entries (Search) loop
         Ada.Directories.Get_Next_Entry (Search, Item);
         Check_File
           (Ada.Directories.Full_Name (Item),
            Ada.Directories.Simple_Name (Item));
      end loop;
      Ada.Directories.End_Search (Search);
   end Check_Dependency_Boundary;

   ---------------------------------------------------------------------------
   --  Fixture-provenance audit (spec 55): every fixtures subdirectory carries a
   --  provenance/license note (README.md), and the corpus index is present.
   ---------------------------------------------------------------------------

   procedure Check_Fixture_Provenance is
      Base   : constant String := "smtplib_tests/tests/fixtures";
      Search : Ada.Directories.Search_Type;
      Item   : Ada.Directories.Directory_Entry_Type;
   begin
      Need_File (Base & "/README.md");
      if not Files.Directory_Exists (The_Root & "/" & Base) then
         return;
      end if;
      Ada.Directories.Start_Search
        (Search, The_Root & "/" & Base, "",
         Filter => [Ada.Directories.Directory => True, others => False]);
      while Ada.Directories.More_Entries (Search) loop
         Ada.Directories.Get_Next_Entry (Search, Item);
         declare
            Simple : constant String := Ada.Directories.Simple_Name (Item);
         begin
            if Simple /= "." and then Simple /= ".." then
               if not Files.File_Exists
                        (The_Root & "/" & Base & "/" & Simple & "/README.md")
               then
                  Fail ("fixture directory lacks a provenance note: "
                        & Base & "/" & Simple & "/README.md");
               end if;
            end if;
         end;
      end loop;
      Ada.Directories.End_Search (Search);
   end Check_Fixture_Provenance;

   ---------------------------------------------------------------------------
   --  Invariant-registry consistency (spec 54/55): every entry is well-formed
   --  (all required fields), every referenced test ID exists in the corpus
   --  (stale references are flagged), and every enforced/deferred invariant is
   --  covered by at least one existing test.
   ---------------------------------------------------------------------------

   procedure Check_Invariant_Registry is
      Path : constant String :=
        The_Root & "/docs/architecture/invariants.smtplib";

      type Req_Field is
        (F_Id, F_Title, F_Statement, F_Packages, F_Enforcement,
         F_Unit_Tests, F_Integration_Tests, F_Proof,
         F_Release_Gate_Status, F_Security_Relevance);

      function Key_Of (F : Req_Field) return String is
        (case F is
            when F_Id                  => "id",
            when F_Title               => "title",
            when F_Statement           => "statement",
            when F_Packages            => "packages",
            when F_Enforcement         => "enforcement",
            when F_Unit_Tests          => "unit-tests",
            when F_Integration_Tests   => "integration-tests",
            when F_Proof               => "proof",
            when F_Release_Gate_Status => "release-gate-status",
            when F_Security_Relevance  => "security-relevance");

      Seen        : array (Req_Field) of Boolean := [others => False];
      Have_Fields : Boolean := False;
      Entry_Label : Natural := 0;

      Cur_Id     : Unbounded_String;
      Cur_Status : Unbounded_String;
      Cur_Proof  : Unbounded_String;
      Cur_Tests  : Unbounded_String;

      function Trim (S : String) return String is
         First : Integer := S'First;
         Last  : Integer := S'Last;
      begin
         while First <= Last and then S (First) = ' ' loop
            First := First + 1;
         end loop;
         while Last >= First
           and then (S (Last) = ' ' or else S (Last) = ASCII.CR)
         loop
            Last := Last - 1;
         end loop;
         return S (First .. Last);
      end Trim;

      --  Check every comma-separated referenced test ID in Cur_Tests against the
      --  corpus, and report whether at least one existing test was found.
      procedure Check_References (Found_Any : out Boolean) is
         List  : constant String := To_String (Cur_Tests);
         Start : Integer := List'First;

         procedure One (Token_Raw : String) is
            Token : constant String := Trim (Token_Raw);
         begin
            if Token = "" or else Token = "none" then
               return;
            end if;
            if Corpus.Contains (To_Unbounded_String (Token)) then
               Found_Any := True;
            else
               Fail ("invariants.smtplib: invariant " & To_String (Cur_Id)
                     & " references a test ID absent from smtplib_tests/src: '"
                     & Token & "' (stale reference)");
            end if;
         end One;
      begin
         Found_Any := False;
         for I in List'Range loop
            if List (I) = ',' then
               One (List (Start .. I - 1));
               Start := I + 1;
            end if;
         end loop;
         if Start <= List'Last then
            One (List (Start .. List'Last));
         end if;
      end Check_References;

      procedure Finish_Entry is
      begin
         if Have_Fields then
            for F in Req_Field loop
               if not Seen (F) then
                  Fail
                    ("invariants.smtplib: entry starting at line"
                     & Natural'Image (Entry_Label)
                     & " is missing field '" & Key_Of (F) & "'");
               end if;
            end loop;

            declare
               Status    : constant String := To_String (Cur_Status);
               Proof     : constant String := To_String (Cur_Proof);
               Found_Any : Boolean;
            begin
               Check_References (Found_Any);
               --  Coverage: an enforced or deferred invariant must be covered by
               --  at least one existing test. A proven invariant may rely on the
               --  proof gate instead (proof: proven). Planned invariants are not
               --  yet required to have tests.
               if (Status = "enforced" or else Status = "deferred")
                 and then not Found_Any
               then
                  Fail ("invariants.smtplib: invariant " & To_String (Cur_Id)
                        & " (" & Status
                        & ") has no existing test reference");
               elsif Status = "proven"
                 and then not Found_Any and then Proof /= "proven"
               then
                  Fail ("invariants.smtplib: invariant " & To_String (Cur_Id)
                        & " (proven) has neither a test reference nor proof");
               end if;
            end;
         end if;
         Seen := [others => False];
         Have_Fields := False;
         Cur_Id     := Null_Unbounded_String;
         Cur_Status := Null_Unbounded_String;
         Cur_Proof  := Null_Unbounded_String;
         Cur_Tests  := Null_Unbounded_String;
      end Finish_Entry;

      procedure Handle_Line (Raw : String; Number : Positive) is
         Line  : constant String := Trim (Raw);
         Colon : Natural := 0;
      begin
         if Line'Length = 0 then
            Finish_Entry;
            return;
         end if;
         if Line (Line'First) = '#' then
            return;
         end if;
         for I in Line'Range loop
            if Line (I) = ':' then
               Colon := I;
               exit;
            end if;
         end loop;
         if Colon = 0 or else Colon = Line'First then
            Fail
              ("invariants.smtplib: malformed line"
               & Positive'Image (Number) & ": " & Line);
            return;
         end if;
         if not Have_Fields then
            Entry_Label := Number;
         end if;
         Have_Fields := True;
         declare
            Key : constant String :=
              Ada.Characters.Handling.To_Lower
                (Trim (Line (Line'First .. Colon - 1)));
            Val : constant String := Trim (Line (Colon + 1 .. Line'Last));
         begin
            for F in Req_Field loop
               if Key = Key_Of (F) then
                  Seen (F) := True;
               end if;
            end loop;
            if Key = "id" then
               Cur_Id := To_Unbounded_String (Val);
            elsif Key = "release-gate-status" then
               Cur_Status := To_Unbounded_String (Val);
            elsif Key = "proof" then
               Cur_Proof := To_Unbounded_String (Val);
            elsif Key = "unit-tests" or else Key = "integration-tests" then
               if Length (Cur_Tests) > 0 then
                  Append (Cur_Tests, ",");
               end if;
               Append (Cur_Tests, Val);
            end if;
         end;
      end Handle_Line;

      Start  : Integer := 1;
      Number : Positive := 1;
   begin
      if not Files.File_Exists (Path) then
         Fail
           ("missing invariant registry: "
            & "docs/architecture/invariants.smtplib");
         return;
      end if;
      declare
         Content : constant String := Files.Read_Raw_File (Path);
      begin
         Start := Content'First;
         for I in Content'Range loop
            if Content (I) = ASCII.LF then
               Handle_Line (Content (Start .. I - 1), Number);
               Start := I + 1;
               Number := Number + 1;
            end if;
         end loop;
         if Start <= Content'Last then
            Handle_Line (Content (Start .. Content'Last), Number);
         end if;
      end;
      Finish_Entry;
   end Check_Invariant_Registry;

   ---------------------------------------------------------------------------
   --  Build + run gates.
   ---------------------------------------------------------------------------

   procedure Check_Build_And_Test is
      Alr     : constant String := Proc.Locate_Command ("alr");
      No_Args : constant GNAT.OS_Lib.Argument_List := [];

      procedure Build_And_Run (Label, Rel_Dir, Binary : String) is
         Dir : constant String := The_Root & "/" & Rel_Dir;
      begin
         if Run ("build " & Label, Dir, Alr,
                 [new String'("--non-interactive"), new String'("build")])
         then
            Ignored := Run ("run " & Label, Dir, Dir & "/bin/" & Binary, No_Args);
         end if;
      end Build_And_Run;
   begin
      if not Run ("build core", The_Root, Alr,
                  [new String'("--non-interactive"), new String'("build")])
      then
         return;
      end if;
      Build_And_Run ("tests", "smtplib_tests", "tests");
      Build_And_Run ("example hello_smtplib", "smtplib_examples", "hello_smtplib");
   end Check_Build_And_Test;

   procedure Check_Prove is
      Alr   : constant String := Proc.Locate_Command ("alr");
      Cache : constant String :=
        Ada.Directories.Full_Name (The_Root) & "/obj/spark/gnatprove-cache";
   begin
      --  GNATprove speed. -j0 uses every core (gnatprove defaults to one).
      --  Z3 goes first: it settles the nonlinear-arithmetic checks CVC5 can
      --  spend thousands of steps on, and CVC5 still follows for the rest;
      --  Alt-Ergo stays last, where its fast failures cost nothing.
      --  --memcached-server=file:<dir> (no server involved) keeps every
      --  proved result in spark_smtplib.gpr's object dir and reuses it on
      --  later runs, so after an edit only the touched checks are proved
      --  again. The path must be absolute and the folder must exist.
      Ada.Directories.Create_Path (Cache);
      Ignored :=
        Run ("gnatprove", The_Root, Alr,
             [new String'("--non-interactive"),
              new String'("exec"), new String'("--"),
              new String'("gnatprove"),
              new String'("-P"), new String'("spark_smtplib.gpr"),
              new String'("--level=2"), new String'("--report=all"),
              new String'("-j0"), new String'("--prover=z3,cvc5,altergo"),
              new String'("--memcached-server=file:" & Cache)]);
   end Check_Prove;

begin
   --  Pure producers run standalone (no gate coupling).
   if Proc.Has_Argument ("--manifest") then
      Do_Print_Manifest;
      return;
   elsif Proc.Has_Argument ("--write-manifest") then
      Do_Write_Manifest;
      return;
   elsif Proc.Has_Argument ("--propose-golden-update") then
      Do_Propose_Golden;
      return;
   elsif Proc.Has_Argument ("--accept-golden-update") then
      Do_Accept_Golden;
      return;
   end if;

   Build_Corpus;

   Check_Surface;
   Check_Dependency_Boundary;

   declare
      Stale_Docs : constant String :=
        Project_Tools.Release_Checks.Stale_Doc_Scaffolding (The_Root);
   begin
      if Stale_Docs /= "" then
         Fail ("docs carry stale scaffolding -- describe current state, not a "
               & "future phase:" & ASCII.LF & Stale_Docs);
      end if;
   end;
   Check_Fixture_Provenance;
   Check_Invariant_Registry;

   if Proc.Has_Argument ("--release") or else Proc.Has_Argument ("--verify-golden")
   then
      Check_Verify_Golden;
   end if;

   if Proc.Has_Argument ("--verify-manifest") then
      Check_Verify_Manifest;
   end if;

   if Proc.Has_Argument ("--release") then
      Check_Build_And_Test;
   end if;

   if Proc.Has_Argument ("--prove") then
      Check_Prove;
   end if;

   if Errors = 0 then
      Put_Line ("check_smtplib: all checks passed");
   else
      Put_Line
        (Standard_Error, "check_smtplib:" & Natural'Image (Errors) & " error(s)");
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Check_Smtplib;
