with Ada.Command_Line;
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

      --  Core keystone units.
      Need_File ("src/smtplib.ads");
   end Check_Surface;

   --  Dependency-boundary audit: the core is a low-level library. Any of these
   --  `with` clauses in src/ means an application-stack or host/backend concern
   --  leaked into the core. Note "Smtplib" itself is the core namespace and is
   --  NOT forbidden. The list is seeded for Phase 0 and tightened later (the
   --  internal layer separation lands when the packages exist).
   procedure Check_File (Full : String; Name : String) is
      procedure Forbid (Pkg : String) is
      begin
         if Files.File_Contains (Full, "with " & Pkg) then
            Fail (Name & ": forbidden core dependency 'with " & Pkg & "'");
         end if;
      end Forbid;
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
      --  backend/internal units that arrive in later phases, never in general
      --  src/.
      Forbid ("GNAT.Sockets");
      Forbid ("AWS");
      Forbid ("Ada.Directories");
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

begin
   Check_Surface;
   Check_Dependency_Boundary;

   if Proc.Has_Argument ("--release") then
      Check_Build_And_Test;
   end if;

   if Errors = 0 then
      Put_Line ("check_smtplib: all checks passed");
   else
      Put_Line
        (Standard_Error, "check_smtplib:" & Natural'Image (Errors) & " error(s)");
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Check_Smtplib;
