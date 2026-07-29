--  Smtplib.Configuration -- implementation.
with Ada.Directories;

package body Smtplib.Configuration is

   package U renames Smtplib.Unsafe;
   package Tls renames Smtplib.Tls;
   package Px renames Smtplib.Proxies;
   package Sp renames Smtplib.Spooling;

   ---------------------------------------------------------------------------
   --  Retry backoff schedule (bounded, caller-driven)
   ---------------------------------------------------------------------------

   function Delay_Before_Attempt
     (Policy : Retry_Policy; Attempt : Attempt_Count) return Duration
   is
      Span : Duration;
   begin
      --  The first attempt is immediate.
      if Attempt <= 1 then
         return 0.0;
      end if;

      --  Exponential backoff: Base_Delay * Multiplier**(Attempt-2), capped at
      --  Max_Delay. Bounded by construction; no scheduler, no persistence.
      Span := Policy.Base_Delay;
      for Step in 2 .. Natural (Attempt) - 1 loop
         Span := Span * Duration (Policy.Multiplier);
         exit when Span >= Policy.Max_Delay;
      end loop;

      if Span > Policy.Max_Delay then
         Span := Policy.Max_Delay;
      end if;
      return Span;
   end Delay_Before_Attempt;

   ---------------------------------------------------------------------------
   --  Runtime
   ---------------------------------------------------------------------------

   function Make_Runtime
     (Resolver          : access Net.Resolution.Resolver'Class := null;
      Connector         : access Net.Connectors.Connector'Class := null;
      Tls_Backend       : access Tls.Tls_Backend'Class := null;
      Provider          : access Auth.Credential_Provider'Class := null;
      Random            : access Smtplib.Extensions.Random_Source'Class := null;
      Capabilities      : Backends.Backend_Capabilities := Backends.No_Capabilities;
      Driver            : Net.Connectors.Race_Driver :=
        Net.Connectors.Sequential_Driver;
      Provider_Shareable : Boolean := True;
      Diagnostics       : access Smtplib.Extensions.Diagnostic_Sink'Class := null;
      Progress          : access Smtplib.Extensions.Progress_Sink'Class := null)
      return Client_Runtime is
     (Resolver          => Resolver,
      Connector         => Connector,
      Tls_Backend       => Tls_Backend,
      Provider          => Provider,
      Random            => Random,
      Caps              => Capabilities,
      Driver            => Driver,
      Provider_Shareable => Provider_Shareable,
      Diagnostics       => Diagnostics,
      Progress          => Progress);

   ---------------------------------------------------------------------------
   --  Result accessors
   ---------------------------------------------------------------------------

   function Value
     (Result : Configuration_Result) return Client_Configuration is
     (Result.The_Value);

   function Error (Result : Configuration_Result) return Errors.Error is
     (Result.The_Error);

   ---------------------------------------------------------------------------
   --  Builder
   ---------------------------------------------------------------------------

   function New_Builder return Configuration_Builder is
      B : Configuration_Builder;
   begin
      return B;
   end New_Builder;

   procedure Set_Endpoint
     (Builder : in out Configuration_Builder; Endpoint : Net.Endpoint) is
   begin
      Builder.State.Endpoint := Endpoint;
      Builder.State.Has_Endpoint := True;
   end Set_Endpoint;

   procedure Set_Tls
     (Builder           : in out Configuration_Builder;
      Settings          : Tls.Tls_Settings;
      Starttls          : Tls.Starttls_Policy := Tls.Opportunistic;
      Require_Revocation : Boolean := False) is
   begin
      Builder.State.Tls := Settings;
      Builder.State.Starttls := Starttls;
      Builder.State.Require_Revocation := Require_Revocation;
   end Set_Tls;

   procedure Set_Proxy
     (Builder : in out Configuration_Builder; Proxy : Px.Proxy_Settings) is
   begin
      Builder.State.Proxy := Proxy;
   end Set_Proxy;

   procedure Set_Authentication
     (Builder    : in out Configuration_Builder;
      Auto       : Boolean;
      Policy     : Auth.Selection_Policy := Auth.Default_Policy;
      Permission : U.Plaintext_Auth_Permission := U.No_Plaintext_Auth_Permission)
   is
   begin
      Builder.State.Auto_Auth := Auto;
      Builder.State.Auth_Pol := Policy;
      Builder.State.Plain_Auth := Permission;
   end Set_Authentication;

   procedure Set_Protocol
     (Builder : in out Configuration_Builder; Policy : Protocol_Policy) is
   begin
      Builder.State.Prot := Policy;
   end Set_Protocol;

   procedure Set_Timeouts
     (Builder : in out Configuration_Builder;
      Timeouts : Sessions.Phase_Timeouts) is
   begin
      Builder.State.Times := Timeouts;
   end Set_Timeouts;

   procedure Set_Limits
     (Builder : in out Configuration_Builder;
      Limits  : Smtplib.Limits.Resource_Limits) is
   begin
      Builder.State.Lims := Limits;
   end Set_Limits;

   procedure Set_Transaction_Policy
     (Builder     : in out Configuration_Builder;
      Policy      : Transactions.Transaction_Policy;
      Require_Dsn : Boolean := False) is
   begin
      Builder.State.Txn := Policy;
      Builder.State.Require_Dsn := Require_Dsn;
   end Set_Transaction_Policy;

   procedure Set_Retry
     (Builder : in out Configuration_Builder; Policy : Retry_Policy) is
   begin
      Builder.State.Retry_Pol := Policy;
   end Set_Retry;

   procedure Set_Diagnostics
     (Builder : in out Configuration_Builder; Mode : Privacy_Mode) is
   begin
      Builder.State.Privacy := Mode;
   end Set_Diagnostics;

   procedure Set_Session_Reuse
     (Builder : in out Configuration_Builder; Policy : Reuse_Policy) is
   begin
      Builder.State.Reuse := Policy;
   end Set_Session_Reuse;

   procedure Set_Pool
     (Builder : in out Configuration_Builder; Pool : Pool_Config) is
   begin
      Builder.State.Pool := Pool;
   end Set_Pool;

   procedure Set_Spool
     (Builder : in out Configuration_Builder; Spool : Sp.Spool_Policy) is
   begin
      Builder.State.Spool := Spool;
   end Set_Spool;

   procedure Set_Serialization_Profile
     (Builder : in out Configuration_Builder;
      Profile : Smtplib.Serialization.Serialization_Profile) is
   begin
      Builder.State.Profile := Profile;
   end Set_Serialization_Profile;

   procedure Set_Runtime
     (Builder : in out Configuration_Builder; Runtime : Client_Runtime) is
   begin
      Builder.State.Runtime := Runtime;
   end Set_Runtime;

   procedure Declare_Raw_Message_Trusted
     (Builder   : in out Configuration_Builder;
      Assertion : U.Trusted_Raw_Message_Assertion) is
   begin
      Builder.State.Trusted_Raw := Assertion;
   end Declare_Raw_Message_Trusted;

   ---------------------------------------------------------------------------
   --  Session mapping
   ---------------------------------------------------------------------------

   function To_Session_Config
     (Config : Client_Configuration) return Sessions.Session_Config is
     (Sessions.Make_Config
        (Endpoint            => Config.State.Endpoint,
         Tls_Settings        => Config.State.Tls,
         Starttls            => Config.State.Starttls,
         Proxy               => Config.State.Proxy,
         Auto_Authenticate   => Config.State.Auto_Auth,
         Auth_Policy         => Config.State.Auth_Pol,
         Allow_Helo_Fallback => Config.State.Prot.Allow_Helo_Fallback,
         Timeouts            => Config.State.Times));

   function To_Session_Backends
     (Config : Client_Configuration) return Sessions.Session_Backends is
     (Sessions.Make_Backends
        (Resolver    => Config.State.Runtime.Resolver,
         Connector   => Config.State.Runtime.Connector,
         Tls_Backend => Config.State.Runtime.Tls_Backend,
         Provider    => Config.State.Runtime.Provider,
         Random      => Config.State.Runtime.Random,
         Driver      => Config.State.Runtime.Driver));

   ---------------------------------------------------------------------------
   --  Unsafe-choice harvest
   ---------------------------------------------------------------------------

   use type U.Unsafe_Choice_Set;

   function Harvest_Unsafe (S : Config_State) return U.Unsafe_Choice_Set is
     (Tls.Unsafe_Choices (S.Tls)
      or Px.Unsafe_Choices (S.Proxy)
      or U.Choices (S.Plain_Auth)
      or U.Choices (S.Trusted_Raw)
      or U.Choices (S.Retry_Pol.Duplicate_Risk));

   procedure Add_Unsafe_Warnings
     (Set   : U.Unsafe_Choice_Set;
      Notes : in out Results.Warning_List)
   is
      use Results;
   begin
      if U.Contains (Set, U.Tls_Without_Verification) then
         Notes := Append
           (Notes, Make_Warning
              (Tls_Verification_Disabled, "tls verification disabled"));
      end if;
      if U.Contains (Set, U.Plaintext_Authentication_Permitted) then
         Notes := Append
           (Notes, Make_Warning
              (Insecure_Authentication_Enabled,
               "plaintext authentication permitted"));
      end if;
      if U.Contains (Set, U.Proxy_Basic_Over_Cleartext) then
         Notes := Append
           (Notes, Make_Warning
              (Insecure_Authentication_Enabled,
               "proxy basic over cleartext"));
      end if;
      if U.Contains (Set, U.Trusted_Raw_Message) then
         Notes := Append
           (Notes, Make_Warning
              (Nonstandard_Server_Behavior, "trusted raw message declared"));
      end if;
      if U.Contains (Set, U.Duplicate_Risk_Retry_Acknowledged) then
         Notes := Append
           (Notes, Make_Warning
              (Nonstandard_Server_Behavior,
               "duplicate-risk retry acknowledged"));
      end if;
   end Add_Unsafe_Warnings;

   ---------------------------------------------------------------------------
   --  Finalize
   ---------------------------------------------------------------------------

   function Finalize
     (Builder : Configuration_Builder) return Configuration_Result
   is
      S       : Config_State renames Builder.State;
      Notes   : Results.Warning_List := Results.No_Warnings;
      Unsafe  : constant U.Unsafe_Choice_Set := Harvest_Unsafe (Builder.State);

      use type Net.Connection_Security;
      use type Tls.Starttls_Policy;
      use type Tls.Tls_Version;
      use type Tls.Trust_Source;
      use type Transactions.Dsn_Fallback;

      Sec       : constant Net.Connection_Security :=
        Net.Endpoint_Security (S.Endpoint);
      Tls_Sec   : constant Net.Connection_Security := Tls.Security_Mode (S.Tls);
      Tls_Used  : constant Boolean :=
        Sec in Net.Starttls | Net.Implicit_Tls;
      Tls_Guaranteed : constant Boolean :=
        Sec = Net.Implicit_Tls
        or else (Sec = Net.Starttls and then S.Starttls = Tls.Required);

      function Fail
        (F : Config_Fault; Key : String; Ctx : String := "")
         return Configuration_Result is
        (Ok        => False,
         Notes     => Notes,
         The_Fault => F,
         The_Error => Errors.Make
           (Kind        => Errors.Invalid_Input,
            Domain      => Errors.Configuration_Domain,
            Phase       => Errors.Configuration_Phase,
            Message_Key => Key,
            Context     => Ctx));
   begin
      Add_Unsafe_Warnings (Unsafe, Notes);

      --  No endpoint was set.
      if not S.Has_Endpoint then
         return Fail (No_Endpoint, "smtplib.configuration.no-endpoint");
      end if;

      --  Resource limits must be internally consistent.
      declare
         VR : constant Smtplib.Limits.Validation_Results.Result :=
           Smtplib.Limits.Validate (S.Lims);
      begin
         if Smtplib.Limits.Validation_Results.Is_Failure (VR) then
            return Fail (Invalid_Limits, "smtplib.configuration.invalid-limits");
         end if;
      end;

      --  (1) STARTTLS required on an implicit-TLS endpoint: STARTTLS cannot be
      --  applied to a connection that is already TLS from the first byte.
      if Sec = Net.Implicit_Tls and then S.Starttls = Tls.Required then
         return Fail
           (Starttls_Required_With_Implicit_Tls,
            "smtplib.configuration.starttls-required-with-implicit-tls");
      end if;

      --  (2) An implicit-TLS endpoint needs implicit-TLS settings.
      if Sec = Net.Implicit_Tls and then Tls_Sec /= Net.Implicit_Tls then
         return Fail
           (Missing_Tls_For_Implicit,
            "smtplib.configuration.missing-tls-for-implicit");
      end if;

      --  (4) Verification disabled without the traceable unsafe choice.
      if (not Tls.Verifies_Peer (S.Tls)
          or else not Tls.Verifies_Hostname (S.Tls))
        and then not U.Contains (Unsafe, U.Tls_Without_Verification)
      then
         return Fail
           (Verification_Off_Without_Unsafe_Choice,
            "smtplib.configuration.verification-off-without-unsafe-choice");
      end if;

      --  (5) Hostname verification without a valid TLS identity.
      if Tls_Used and then Tls.Verifies_Hostname (S.Tls)
        and then Net.Endpoint_Tls_Server_Name (S.Endpoint) = ""
      then
         return Fail
           (Hostname_Verification_Without_Identity,
            "smtplib.configuration.hostname-verification-without-identity");
      end if;

      --  (3) Authentication over a transport that does not guarantee TLS,
      --  without the explicit plaintext-auth permission (section 4).
      if S.Auto_Auth and then not Tls_Guaranteed
        and then not U.Contains (Unsafe, U.Plaintext_Authentication_Permitted)
      then
         return Fail
           (Auth_Over_Plaintext_Not_Permitted,
            "smtplib.configuration.auth-over-plaintext-not-permitted");
      end if;

      --  (6) Require_Bdat while chunking disabled.
      if S.Prot.Require_Bdat and then S.Prot.Chunking = Chunk_Disabled then
         return Fail
           (Require_Bdat_While_Chunking_Disabled,
            "smtplib.configuration.require-bdat-while-chunking-disabled");
      end if;

      --  (7) BINARYMIME while BDAT prohibited.
      if S.Prot.Require_Binarymime and then not S.Prot.Allow_Bdat then
         return Fail
           (Binarymime_While_Bdat_Prohibited,
            "smtplib.configuration.binarymime-while-bdat-prohibited");
      end if;

      --  (8) SMTPUTF8 required under HELO-only operation.
      if S.Prot.Smtputf8 = Utf8_Required and then not S.Prot.Ehlo_Required then
         return Fail
           (Smtputf8_Required_Under_Helo_Only,
            "smtplib.configuration.smtputf8-required-under-helo-only");
      end if;

      --  DSN required but the transaction policy omits DSN when unadvertised.
      if S.Require_Dsn
        and then S.Txn.On_Missing_Dsn = Transactions.Omit_Dsn_With_Warning
      then
         return Fail
           (Dsn_Required_But_Omitted,
            "smtplib.configuration.dsn-required-but-omitted");
      end if;

      --  (9) Retry limit above the resource limit.
      if Long_Long_Integer (S.Retry_Pol.Max_Attempts) >
         Long_Long_Integer (S.Lims.Max_Retry_Attempts)
      then
         return Fail
           (Retry_Limit_Above_Resource_Limit,
            "smtplib.configuration.retry-limit-above-resource-limit");
      end if;

      --  Retry-of-nonrepeatable without a permitted spool.
      if S.Retry_Pol.Allow_Nonrepeatable
        and then not Sp.Is_Permitted (S.Spool)
      then
         return Fail
           (Retry_Nonrepeatable_Without_Spool,
            "smtplib.configuration.retry-nonrepeatable-without-spool");
      end if;

      --  Exact-size requirement without a permitted spool (a single-use source
      --  could then never be sized without spooling).
      if S.Prot.Require_Exact_Size and then not Sp.Is_Permitted (S.Spool) then
         return Fail
           (Exact_Size_Single_Use_Without_Spool,
            "smtplib.configuration.exact-size-single-use-without-spool");
      end if;

      --  (10) Pool enabled while reuse disabled or single-use.
      if S.Pool.Enabled and then S.Reuse /= Bounded_Reuse then
         return Fail
           (Pool_Without_Reuse, "smtplib.configuration.pool-without-reuse");
      end if;

      --  (11) A non-shareable provider in a shared pool.
      if S.Pool.Enabled and then S.Pool.Shared
        and then not S.Runtime.Provider_Shareable
      then
         return Fail
           (Nonshareable_Provider_In_Shared_Pool,
            "smtplib.configuration.nonshareable-provider-in-shared-pool");
      end if;

      --  (12) A permitted file-backed spool needs a directory that exists.
      if Sp.Is_Permitted (S.Spool)
        and then Sp.Backend (S.Spool) in Sp.File_Only | Sp.Memory_Then_File
      then
         if Sp.Spool_Directory (S.Spool) = "" then
            return Fail
              (Invalid_Spool_Limits,
               "smtplib.configuration.invalid-spool-limits",
               "empty spool directory");
         elsif not Ada.Directories.Exists (Sp.Spool_Directory (S.Spool)) then
            return Fail
              (Trust_Path_Not_Found,
               "smtplib.configuration.spool-directory-not-found");
         end if;
      end if;

      --  Configured trust file / directory and client certificate paths must
      --  exist (no network activity; a read-only stat).
      if Tls.Trust (S.Tls) in Tls.Custom_File | Tls.Custom_Dir
        and then not Ada.Directories.Exists (Tls.Trust_Path (S.Tls))
      then
         return Fail
           (Trust_Path_Not_Found, "smtplib.configuration.trust-path-not-found");
      end if;
      if Tls.Has_Client_Cert (S.Tls)
        and then not Ada.Directories.Exists (Tls.Client_Cert (S.Tls))
      then
         return Fail
           (Trust_Path_Not_Found,
            "smtplib.configuration.client-cert-not-found");
      end if;

      --  (backend honesty) Requested TLS security must be enforceable by the
      --  declared backend capabilities.
      if Tls_Used then
         if Tls.Min_Version (S.Tls) = Tls.Tls_1_2
           and then not S.Runtime.Caps.Tls_1_2
         then
            return Fail
              (Tls_Backend_Cannot_Verify,
               "smtplib.configuration.tls-backend-cannot-verify", "tls-1.2");
         end if;
         if Tls.Min_Version (S.Tls) = Tls.Tls_1_3
           and then not S.Runtime.Caps.Tls_1_3
         then
            return Fail
              (Tls_Backend_Cannot_Verify,
               "smtplib.configuration.tls-backend-cannot-verify", "tls-1.3");
         end if;
         if Tls.Verifies_Peer (S.Tls) then
            if Tls.Trust (S.Tls) = Tls.System_Trust
              and then not S.Runtime.Caps.System_Trust
            then
               return Fail
                 (Tls_Backend_Cannot_Verify,
                  "smtplib.configuration.tls-backend-cannot-verify",
                  "system-trust");
            end if;
            if Tls.Trust (S.Tls) in Tls.Custom_File | Tls.Custom_Dir
              and then not S.Runtime.Caps.Custom_Trust
            then
               return Fail
                 (Tls_Backend_Cannot_Verify,
                  "smtplib.configuration.tls-backend-cannot-verify",
                  "custom-trust");
            end if;
         end if;
         if Tls.Has_Client_Cert (S.Tls)
           and then not S.Runtime.Caps.Client_Certificates
         then
            return Fail
              (Tls_Backend_Cannot_Verify,
               "smtplib.configuration.tls-backend-cannot-verify",
               "client-certificates");
         end if;
      end if;

      --  (backend honesty) Required revocation checking must be supported.
      if S.Require_Revocation and then not S.Runtime.Caps.Revocation_Checks then
         return Fail
           (Revocation_Unsupported_By_Backend,
            "smtplib.configuration.revocation-unsupported-by-backend");
      end if;

      --  Success: freeze the configuration, carrying the harvested unsafe
      --  choices and their warnings.
      if S.Prot.Allow_Helo_Fallback then
         Notes := Results.Append
           (Notes, Results.Make_Warning (Results.Helo_Fallback_Used, ""));
      end if;

      return
        (Ok        => True,
         Notes     => Notes,
         The_Fault => No_Fault,
         The_Value =>
           (State      => Builder.State,
            Notes      => Notes,
            Unsafe_Set => Unsafe));
   end Finalize;

   ---------------------------------------------------------------------------
   --  Secure convenience constructors
   ---------------------------------------------------------------------------

   function Starttls_Submission
     (Host        : String;
      Ehlo        : String;
      Port        : Port_Number := 587;
      Auth_Policy : Auth.Selection_Policy := Auth.Default_Policy)
      return Configuration_Builder
   is
      B : Configuration_Builder;
   begin
      Set_Endpoint
        (B, Net.Make_Endpoint (Host, Port, Net.Starttls, Ehlo));
      Set_Tls
        (B,
         Settings => Tls.Make_Settings
           (Security    => Net.Starttls,
            Min_Version => Tls.Tls_1_2,
            Trust       => Tls.System_Trust),
         Starttls => Tls.Required);
      Set_Authentication (B, Auto => True, Policy => Auth_Policy);
      return B;
   end Starttls_Submission;

   function Implicit_Tls_Submission
     (Host        : String;
      Ehlo        : String;
      Port        : Port_Number := 465;
      Auth_Policy : Auth.Selection_Policy := Auth.Default_Policy)
      return Configuration_Builder
   is
      B : Configuration_Builder;
   begin
      Set_Endpoint
        (B, Net.Make_Endpoint (Host, Port, Net.Implicit_Tls, Ehlo));
      Set_Tls
        (B,
         Settings => Tls.Make_Settings
           (Security    => Net.Implicit_Tls,
            Min_Version => Tls.Tls_1_2,
            Trust       => Tls.System_Trust),
         Starttls => Tls.Disabled);
      Set_Authentication (B, Auto => True, Policy => Auth_Policy);
      return B;
   end Implicit_Tls_Submission;

   function Unauthenticated_Relay
     (Host     : String;
      Ehlo     : String;
      Port     : Port_Number;
      Security : Net.Connection_Security;
      Ack      : Relay_Acknowledgement)
      return Configuration_Builder
   is
      pragma Unreferenced (Ack);
      use type Net.Connection_Security;
      B : Configuration_Builder;
   begin
      Set_Endpoint (B, Net.Make_Endpoint (Host, Port, Security, Ehlo));
      case Security is
         when Net.Implicit_Tls =>
            Set_Tls
              (B,
               Settings => Tls.Make_Settings
                 (Security => Net.Implicit_Tls, Min_Version => Tls.Tls_1_2),
               Starttls => Tls.Disabled);
         when Net.Starttls =>
            Set_Tls
              (B,
               Settings => Tls.Make_Settings
                 (Security => Net.Starttls, Min_Version => Tls.Tls_1_2),
               Starttls => Tls.Required);
         when Net.Plaintext =>
            --  No TLS is attempted; a default (unused) settings value is held.
            Set_Tls
              (B,
               Settings => Tls.Make_Settings (Security => Net.Starttls),
               Starttls => Tls.Disabled);
      end case;
      Set_Authentication (B, Auto => False, Policy => Auth.No_Auth_Policy);
      return B;
   end Unauthenticated_Relay;

end Smtplib.Configuration;
