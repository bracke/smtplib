--  Default_Tls_Tests -- implementation.
with AUnit.Assertions;      use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;               use Smtplib;
with Smtplib.Backends;
with Smtplib.Backends.Default_Tls;
with Smtplib.Backends.Default_Random;
with Smtplib.Configuration;
with Smtplib.Errors;
with Smtplib.Network;
with Smtplib.Network.Connections;
with Smtplib.Tls;

package body Default_Tls_Tests is

   package Bk renames Smtplib.Backends;
   package DT renames Smtplib.Backends.Default_Tls;
   package DR renames Smtplib.Backends.Default_Random;
   package Cfg renames Smtplib.Configuration;
   package Conns renames Smtplib.Network.Connections;
   package Net renames Smtplib.Network;
   package Tls renames Smtplib.Tls;

   use type Tls.Handshake_Status;
   use type Conns.Connection_Reference;
   use type Errors.Error_Kind;
   use type Errors.Error_Domain;
   use type Errors.Operation_Phase;
   use type Cfg.Config_Fault;
   use type Bk.Backend_Capabilities;

   --  A persistent OS random backend for building runtimes.
   Test_RNG : aliased DR.Os_Random_Source := DR.Make;

   ---------------------------------------------------------------------------
   --  A recording connection double: it counts every octet written so a test
   --  can prove the placeholder backend writes nothing.
   ---------------------------------------------------------------------------

   type Recording_Connection is limited new Conns.Connection with record
      Written : Natural := 0;
   end record;

   overriding procedure Read
     (Conn   : in out Recording_Connection;
      Into   : out Octet_Array;
      Last   : out Natural;
      Result : out Conns.Read_Status);

   overriding procedure Write_All
     (Conn   : in out Recording_Connection;
      Data   : Octet_Array;
      Result : out Conns.Write_Result);

   overriding procedure Close (Conn : in out Recording_Connection);

   overriding procedure Read
     (Conn   : in out Recording_Connection;
      Into   : out Octet_Array;
      Last   : out Natural;
      Result : out Conns.Read_Status)
   is
      pragma Unreferenced (Conn);
   begin
      Into   := [others => 0];
      Last   := Into'First - 1;
      Result := Conns.End_Of_Stream;
   end Read;

   overriding procedure Write_All
     (Conn   : in out Recording_Connection;
      Data   : Octet_Array;
      Result : out Conns.Write_Result) is
   begin
      Conn.Written := Conn.Written + Data'Length;
      Result := (Status => Conns.Fully_Written, Bytes_Written => Data'Length);
   end Write_All;

   overriding procedure Close (Conn : in out Recording_Connection) is
      pragma Unreferenced (Conn);
   begin
      null;
   end Close;

   function As_Reference
     (C : access Recording_Connection) return Conns.Connection_Reference
   is
      --  The recording connection is stack-local but outlives the reference.
      pragma Suppress (Accessibility_Check);
   begin
      return Conns.Connection_Reference (C);
   end As_Reference;

   ---------------------------------------------------------------------------
   --  TLS-BACKEND-001: Establish fails closed, hands back no connection, and
   --  writes not a single octet to the underlying connection.
   ---------------------------------------------------------------------------

   procedure Test_Establish_Fails_Closed (T : in out Fixture);
   procedure Test_Establish_Fails_Closed (T : in out Fixture) is
      pragma Unreferenced (T);
      Backend  : DT.Unavailable_Tls_Backend := DT.Make;
      Plain    : aliased Recording_Connection;
      Settings : constant Tls.Tls_Settings :=
        Tls.Make_Settings (Security => Net.Starttls);
      Secured  : Conns.Connection_Reference := As_Reference (Plain'Access);
      Metadata : Tls.Tls_Metadata := Tls.Make_Metadata (Tls.Tls_1_3);
      Status   : Tls.Handshake_Status := Tls.Handshake_Ok;
      Ctx      : Conns.Operation_Context;
   begin
      Backend.Establish
        (Plaintext => As_Reference (Plain'Access),
         Settings  => Settings,
         Hostname  => "mail.example.com",
         Context   => Ctx,
         Secured   => Secured,
         Metadata  => Metadata,
         Status    => Status);

      Assert (Status = Tls.Handshake_No_Backend,
              "the default TLS backend reports Handshake_No_Backend");
      Assert (Secured = null,
              "no secured connection is ever handed back");
      Assert (Plain.Written = 0,
              "not one octet is written to the plaintext connection");

      --  The structured error is honest: TLS domain, TLS phase, unavailable.
      declare
         E : constant Errors.Error := DT.No_Backend_Error;
      begin
         Assert (Errors.Domain (E) = Errors.Tls_Domain, "error domain is TLS");
         Assert (Errors.Phase (E) = Errors.Tls_Phase, "error phase is TLS");
         Assert (Errors.Kind (E) = Errors.Unavailable, "error kind unavailable");
         Assert
           (Errors.Message_Key (E) = "smtplib.tls.no-backend-available",
            "error key is smtplib.tls.no-backend-available");
      end;
   end Test_Establish_Fails_Closed;

   ---------------------------------------------------------------------------
   --  TLS-BACKEND-002: the capability query is honest -- every TLS property is
   --  reported unsupported.
   ---------------------------------------------------------------------------

   procedure Test_Capabilities_Report_Unsupported (T : in out Fixture);
   procedure Test_Capabilities_Report_Unsupported (T : in out Fixture) is
      pragma Unreferenced (T);
      Backend : constant DT.Unavailable_Tls_Backend := DT.Make;
      Caps    : constant Bk.Backend_Capabilities := DT.Capabilities (Backend);
   begin
      Assert (not Caps.Tls_1_2, "TLS 1.2 is unsupported");
      Assert (not Caps.Tls_1_3, "TLS 1.3 is unsupported");
      Assert (not Caps.System_Trust, "system trust is unsupported");
      Assert (not Caps.Custom_Trust, "custom trust is unsupported");
      Assert (not Caps.Client_Certificates, "client certs are unsupported");
      Assert (not Caps.Channel_Binding, "channel binding is unsupported");
      Assert (not Caps.Revocation_Checks, "revocation checks are unsupported");
      Assert (Caps = Bk.No_Capabilities,
              "the declaration enforces nothing at all");
   end Test_Capabilities_Report_Unsupported;

   ---------------------------------------------------------------------------
   --  TLS-BACKEND-003: a STARTTLS submission wired to only the default TLS
   --  backend fails Finalize with Tls_Backend_Cannot_Verify -- the app can
   --  never proceed believing TLS is active.
   ---------------------------------------------------------------------------

   procedure Test_Finalize_Rejects_Tls_On_Default (T : in out Fixture);
   procedure Test_Finalize_Rejects_Tls_On_Default (T : in out Fixture) is
      pragma Unreferenced (T);
      Backend : aliased DT.Unavailable_Tls_Backend := DT.Make;
      B  : Cfg.Configuration_Builder :=
        Cfg.Starttls_Submission ("smtp.example.com", "client.example");
      RT : constant Cfg.Client_Runtime :=
        Cfg.Make_Runtime
          (Random       => Test_RNG'Access,
           Tls_Backend  => Backend'Access,
           Capabilities => DT.Capabilities (Backend));
      CR : Cfg.Configuration_Result;
   begin
      Cfg.Set_Runtime (B, RT);
      CR := Cfg.Finalize (B);
      Assert (not Cfg.Is_Success (CR),
              "a STARTTLS config on the default TLS backend must be rejected");
      Assert (Cfg.Fault (CR) = Cfg.Tls_Backend_Cannot_Verify,
              "the fault is Tls_Backend_Cannot_Verify: got "
              & Cfg.Config_Fault'Image (Cfg.Fault (CR)));
   end Test_Finalize_Rejects_Tls_On_Default;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create
           ("TLS-BACKEND-001: the default backend Establish fails closed and "
            & "writes nothing", Test_Establish_Fails_Closed'Access));
      Suite.Add_Test
        (Caller.Create
           ("TLS-BACKEND-002: the capability query reports TLS unsupported",
            Test_Capabilities_Report_Unsupported'Access));
      Suite.Add_Test
        (Caller.Create
           ("TLS-BACKEND-003: Finalize rejects a TLS config that relies only "
            & "on the default backend", Test_Finalize_Rejects_Tls_On_Default'Access));
   end Add_Tests;

end Default_Tls_Tests;
