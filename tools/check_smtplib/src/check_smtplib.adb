with Ada.Command_Line;
with Ada.Characters.Handling;
with Ada.Directories;
with Ada.Text_IO;

with GNAT.OS_Lib;

with Project_Tools.Files;
with Project_Tools.Processes;

--  Release and dependency-boundary guard for the smtplib core. Written entirely
--  in Ada: the boundary audit scans the core sources directly. The smtplib core
--  (src/) is a low-level, layered SMTP/MIME library -- it must never reach up
--  into the application stack (Web/Identity/Jobs/...) and its general sources
--  must not leak a host or backend transport concern (sockets/AWS/filesystem).
--  Those live only in the dedicated backend/internal units that arrive later.
--
--    (default)   required-surface + dependency-boundary audit
--    --release   + build the library, build/run the tests and the examples
--    --prove     run the GNATprove proof gate (spark_smtplib.gpr, level 2);
--                opt-in and independent of --release so the day-to-day gate
--                never depends on the SPARK toolchain being installed.
procedure Check_Smtplib is

   use Ada.Text_IO;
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

   --  The public surface the ecosystem is expected to keep. Grown per phase as
   --  keystone packages land. Phase 0 asserts the crates and the root spec.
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

      --  The foundational invariants must be registered.
      Need_File ("docs/architecture/invariants.smtplib");
   end Check_Surface;

   --  Dependency-boundary audit: the core is a low-level library. Any of these
   --  `with` clauses in src/ means an application-stack or host/backend concern
   --  leaked into the core. Note "Smtplib" itself is the core namespace and is
   --  NOT forbidden. The list is seeded for Phase 0 and tightened later (the
   --  internal layer separation lands when the packages exist).
   procedure Check_File (Full : String; Name : String) is
      --  Host file I/O (Stream_IO, Directories) is isolated to the file-backed
      --  content source, the file sink, the spooling unit, and the configuration
      --  finalizer (which performs a read-only existence stat of configured
      --  trust / client-certificate / spool paths, no network activity),
      --  mirroring how GNAT.Sockets is isolated to the network backend. Those
      --  units alone are exempt from the host-I/O forbids; every other src/ unit
      --  is not.
      File_Source_Unit : constant Boolean :=
        Name = "smtplib-message_sources-files.ads"
        or else Name = "smtplib-message_sources-files.adb"
        or else Name = "smtplib-serialization-sinks-files.ads"
        or else Name = "smtplib-serialization-sinks-files.adb"
        or else Name = "smtplib-spooling.ads"
        or else Name = "smtplib-spooling.adb"
        or else Name = "smtplib-configuration.adb";

      --  GNAT.Sockets is isolated to the default network backend and its
      --  private raw-socket helper, exactly as host file I/O is isolated to the
      --  file-source and spool units. Those two units alone are exempt from the
      --  socket forbid; every other src/ unit is not.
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

      --  A host-I/O dependency permitted only in the file-source unit.
      procedure Forbid_Host_Io (Pkg : String) is
      begin
         if not File_Source_Unit then
            Forbid (Pkg);
         end if;
      end Forbid_Host_Io;

      --  A raw-socket dependency permitted only in the network backend units.
      procedure Forbid_Socket (Pkg : String) is
      begin
         if not Network_Backend_Unit then
            Forbid (Pkg);
         end if;
      end Forbid_Socket;
   begin
      --  Application-stack layers a low-level mail library must never reach up
      --  into.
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
      --  Host and backend transport leaks: allowed only in the dedicated
      --  backend/internal units, never in general src/. GNAT.Sockets is
      --  confined to the default network backend and its raw-socket helper.
      Forbid_Socket ("GNAT.Sockets");
      Forbid ("AWS");
      --  File I/O: permitted only in the file-backed content source.
      Forbid_Host_Io ("Ada.Directories");
      Forbid_Host_Io ("Ada.Streams.Stream_IO");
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

   --  Invariant-registry parser: reads docs/architecture/invariants.smtplib,
   --  splits it into entries, and fails the gate when any entry is missing a
   --  required field or carries a line that is neither a comment, a blank
   --  separator, nor a "key: value" field. It does not yet cross-check test
   --  coverage against the entries.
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
         end if;
         Seen := [others => False];
         Have_Fields := False;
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
         begin
            for F in Req_Field loop
               if Key = Key_Of (F) then
                  Seen (F) := True;
               end if;
            end loop;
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

   procedure Check_Build_And_Test is
      Alr     : constant String := Proc.Locate_Command ("alr");
      No_Args : constant GNAT.OS_Lib.Argument_List := [];

      --  Build a crate and run a produced binary.
      procedure Build_And_Run
        (Label, Rel_Dir, Binary : String)
      is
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

   --  GNATprove proof gate: prove the pure computational units (codecs, reply
   --  classification, DATA dot-transparency core, state-machine transition
   --  validator) free of run-time errors at level 2 via spark_smtplib.gpr. This
   --  is opt-in (--prove); it is deliberately NOT part of --release so ordinary
   --  runs never require the SPARK toolchain.
   procedure Check_Prove is
      Alr : constant String := Proc.Locate_Command ("alr");
   begin
      Ignored :=
        Run ("gnatprove", The_Root, Alr,
             [new String'("--non-interactive"),
              new String'("exec"), new String'("--"),
              new String'("gnatprove"),
              new String'("-P"), new String'("spark_smtplib.gpr"),
              new String'("--level=2"), new String'("--report=all"),
              new String'("-j0")]);
   end Check_Prove;

begin
   Check_Surface;
   Check_Dependency_Boundary;
   Check_Invariant_Registry;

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
