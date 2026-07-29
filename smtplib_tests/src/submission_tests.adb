--  Submission_Tests -- implementation.
with AUnit.Assertions;      use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;               use Smtplib;
with Smtplib.Addresses;
with Smtplib.Backends;
with Smtplib.Backends.Default_Random;
with Smtplib.Configuration;
with Smtplib.Envelopes;
with Smtplib.Errors;
with Smtplib.Headers;
with Smtplib.Messages;
with Smtplib.Mime;
with Smtplib.Message_Sources;
with Smtplib.Message_Sources.Memory;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Connectors;
with Smtplib.Network.Resolution;
with Smtplib.Proxies;
with Smtplib.Serialization;
with Smtplib.Spooling;
with Smtplib.Submission;
with Smtplib.Tls;
with Smtplib.Tls.Unsafe;
with Smtplib.Transactions;
with Smtplib.Unsafe;

with Scripted_Servers;
with Tls_Doubles;

package body Submission_Tests is

   package A renames Smtplib.Addresses;
   package Bk renames Smtplib.Backends;
   package DR renames Smtplib.Backends.Default_Random;
   package Cfg renames Smtplib.Configuration;
   package Env renames Smtplib.Envelopes;
   package H renames Smtplib.Headers;
   package M renames Smtplib.Messages;
   package MIME renames Smtplib.Mime;
   package Src renames Smtplib.Message_Sources;
   package Mem renames Smtplib.Message_Sources.Memory;
   package Net renames Smtplib.Network;
   package Clk renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Connectors renames Smtplib.Network.Connectors;
   package Res renames Smtplib.Network.Resolution;
   package Px renames Smtplib.Proxies;
   package Ser renames Smtplib.Serialization;
   package Spl renames Smtplib.Spooling;
   package Sub renames Smtplib.Submission;
   package Tls renames Smtplib.Tls;
   package Txn renames Smtplib.Transactions;
   package U renames Smtplib.Unsafe;

   package SS renames Scripted_Servers;
   package TD renames Tls_Doubles;

   use type SS.Script;
   use type Conns.Connection_Reference;
   use type Cfg.Config_Fault;
   use type Cfg.Reuse_Policy;
   use type Sub.Submission_Outcome;
   use type Sub.Retry_Decision;
   use type Txn.Recipient_Status;
   use type Net.Connection_Security;
   use type Tls.Starttls_Policy;
   use type Tls.Tls_Version;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   --  A persistent OS random backend for building runtimes in tests.
   Test_RNG : aliased DR.Os_Random_Source := DR.Make;

   function Bytes (S : String) return Octet_Array is
      Buf : Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Buf (Buf'First + I) := Octet (Character'Pos (S (S'First + I)));
      end loop;
      return Buf;
   end Bytes;

   ---------------------------------------------------------------------------
   --  Message + plan + envelope builders
   ---------------------------------------------------------------------------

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
      Value := H.Value (H.Make_Message_Id ("m", "test.example"));
   end Next_Message_Id;

   type Seq_Boundaries is new M.Boundary_Provider with record
      N : Natural := 0;
   end record;
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter);
   overriding procedure Next_Boundary
     (Provider : in out Seq_Boundaries; Value : out M.Boundary_Delimiter) is
   begin
      Value := M.Make_Boundary ("b0");
      Provider.N := Provider.N + 1;
   end Next_Boundary;

   function Hmbox (S : String) return A.Header_Mailbox is
     (A.Value (A.Parse_Header_Mailbox (S)));
   function From1 (S : String) return H.Mailbox_List is
     (H.Append (H.Empty_Mailbox_List, Hmbox (S)));

   --  A plan for a small text/plain message (its exact bytes do not matter to
   --  the scripted transport, which only captures the DATA body).
   function Simple_Plan return Ser.Serialization_Plan is
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hello world");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Tree  : constant MIME.Build_Result :=
        MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access);
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock :=
        (D => H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
      PO    : Ser.Plan_Outcome;
      Bo    : M.Build_Outcome;
   begin
      Assert (MIME.Is_Success (Tree), "tree ok");
      M.Set_From (B, From1 ("alice@example.com"));
      M.Add_To (B, A.From_Mailbox (Hmbox ("bob@example.com")), Bo);
      M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Hi")));
      M.Set_Date (B, H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      M.Set_Message_Id (B, H.Value (H.Make_Message_Id ("fixed", "example.com")));
      M.Set_Mime_Root (B, MIME.Value (Tree));
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");
      PO := Ser.Plan (Msg);
      Assert (Ser.Is_Success (PO), "plan ok");
      return Ser.Value (PO);
   end Simple_Plan;

   function Rpath (S : String) return A.Reverse_Path is
     (A.Value (A.Parse_Reverse_Path (S)));
   function Fpath (S : String) return A.Forward_Path is
     (A.Value (A.Parse_Forward_Path (S)));

   function Simple_Envelope (Recipients : Positive := 1) return Env.Envelope is
      E : Env.Envelope := Env.Create_Envelope (Rpath ("<alice@example.com>"));
   begin
      for I in 1 .. Recipients loop
         declare
            AR : constant Env.Add_Result :=
              Env.Add_Recipient
                (E, Fpath ("<user" & Character'Val (Character'Pos ('0') + I)
                           & "@example.com>"));
         begin
            Assert (Env.Is_Success (AR), "add recipient");
            E := Env.Value (AR);
         end;
      end loop;
      return E;
   end Simple_Envelope;

   ---------------------------------------------------------------------------
   --  Scripted transport doubles
   ---------------------------------------------------------------------------

   type Fixed_Resolver is limited new Res.Resolver with null record;
   overriding procedure Resolve
     (This       : in out Fixed_Resolver;
      Host       : Net.Host_Name;
      Preference : Net.Family_Preference;
      Context    : Clk.Operation_Context;
      Addresses  : out Res.Resolved_Addresses;
      Status     : out Res.Resolve_Status);
   overriding procedure Resolve
     (This       : in out Fixed_Resolver;
      Host       : Net.Host_Name;
      Preference : Net.Family_Preference;
      Context    : Clk.Operation_Context;
      Addresses  : out Res.Resolved_Addresses;
      Status     : out Res.Resolve_Status)
   is
      pragma Unreferenced (This, Host, Preference, Context);
   begin
      Addresses := Res.Empty_Addresses;
      Addresses :=
        Res.Append (Addresses, Net.Make_IPv4_Address (127, 0, 0, 1, 25));
      Status := Res.Resolved;
   end Resolve;

   --  A connector that hands out a fresh scripted connection per Connect call,
   --  so a retry opens a new connection (up to four).
   type Conn_Array is array (1 .. 4) of Conns.Connection_Reference;
   type Seq_Connector is limited new Connectors.Connector with record
      Refs : Conn_Array := [others => null];
      Idx  : Natural := 0;
   end record;
   overriding procedure Connect
     (This          : in out Seq_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status);
   overriding procedure Connect
     (This          : in out Seq_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status)
   is
      pragma Unreferenced (Target, Endpoint_Info, Context);
   begin
      This.Idx := This.Idx + 1;
      if This.Idx <= This.Refs'Last and then This.Refs (This.Idx) /= null then
         Conn   := This.Refs (This.Idx);
         Status := Connectors.Connected;
      else
         Conn   := null;
         Status := Connectors.Connect_Failed;
      end if;
   end Connect;

   --  A single-use content source (never repeatable): used to prove a
   --  single-use source is not retried without spooling.
   type Single_Use_Source (Buffer : not null access constant Octet_Array) is
     limited new Src.Content_Source with record
      Cursor : Natural := 0;
      Opened : Boolean := False;
      Spent  : Boolean := False;
   end record;
   overriding function Capabilities
     (S : Single_Use_Source) return Src.Source_Capabilities is
     (Repeatability => Single_Use,
      Size          => Exact_Size (Octet_Count (S.Buffer'Length)),
      Seekable      => False,
      Stability     => Src.Stable);
   overriding procedure Open
     (S : in out Single_Use_Source; Context : Src.Operation_Context;
      Result : out Src.Open_Outcome);
   overriding procedure Read
     (S : in out Single_Use_Source; Into : out Octet_Array;
      Last : out Natural; Status : out Src.Read_Outcome);
   overriding procedure Close (S : in out Single_Use_Source) is null;
   overriding function Last_Error
     (S : Single_Use_Source) return Smtplib.Errors.Error is
     (Src.Source_Error ("smtplib.test.single-use"));
   overriding procedure Open
     (S : in out Single_Use_Source; Context : Src.Operation_Context;
      Result : out Src.Open_Outcome)
   is
      pragma Unreferenced (Context);
   begin
      if S.Spent then
         Result := Src.Already_Consumed;
      else
         S.Spent  := True;
         S.Opened := True;
         S.Cursor := 0;
         Result   := Src.Opened;
      end if;
   end Open;
   overriding procedure Read
     (S : in out Single_Use_Source; Into : out Octet_Array;
      Last : out Natural; Status : out Src.Read_Outcome) is
   begin
      if S.Cursor >= S.Buffer'Length then
         Last := Into'First - 1;
         Status := Src.End_Of_Data;
         return;
      end if;
      declare
         N : constant Natural :=
           Natural'Min (Into'Length, S.Buffer'Length - S.Cursor);
      begin
         Into (Into'First .. Into'First + N - 1) :=
           S.Buffer (S.Buffer'First + S.Cursor
                     .. S.Buffer'First + S.Cursor + N - 1);
         Last := Into'First + N - 1;
         S.Cursor := S.Cursor + N;
         Status := Src.Data_Available;
      end;
   end Read;

   function Ehlo_Reply return String is
     (SS.Cont (250, "mail.example.com Hello")
      & SS.Line (250, "SIZE 1000000"));

   --  Build a relay configuration wired to the scripted transport.
   function Relay_Config
     (Rslv  : access Res.Resolver'Class;
      Cnr   : access Connectors.Connector'Class;
      Retry : Cfg.Retry_Policy := Cfg.No_Retry) return Cfg.Client_Configuration
   is
      B : Cfg.Configuration_Builder :=
        Cfg.Unauthenticated_Relay
          ("mail.example.com", "client.example", 25, Net.Plaintext,
           Cfg.Acknowledge_Unauthenticated_Relay);
      RT : constant Cfg.Client_Runtime :=
        Cfg.Make_Runtime
          (Resolver     => Rslv,
           Connector    => Cnr,
           Random       => Test_RNG'Access,
           Capabilities => Bk.No_Capabilities);
      CR : Cfg.Configuration_Result;
   begin
      Cfg.Set_Runtime (B, RT);
      Cfg.Set_Retry (B, Retry);
      CR := Cfg.Finalize (B);
      Assert (Cfg.Is_Success (CR), "relay config finalizes");
      return Cfg.Value (CR);
   end Relay_Config;

   Retry_Twice : constant Cfg.Retry_Policy :=
     (Enabled        => True,
      Max_Attempts   => 2,
      Base_Delay     => 1.0,
      Max_Delay      => 30.0,
      Multiplier     => 2,
      Allow_Nonrepeatable => False,
      Duplicate_Risk => U.No_Duplicate_Risk_Retry);

   Retry_Thrice_Dup : constant Cfg.Retry_Policy :=
     (Enabled        => True,
      Max_Attempts   => 3,
      Base_Delay     => 1.0,
      Max_Delay      => 30.0,
      Multiplier     => 2,
      Allow_Nonrepeatable => False,
      Duplicate_Risk => U.Acknowledge_Duplicate_Risk_Retry);

   ---------------------------------------------------------------------------
   --  RETRY-*: the pure eligibility decision
   ---------------------------------------------------------------------------

   function Base_Inputs return Sub.Retry_Inputs is
     (Confidence            => Txn.Outcome_Not_Accepted_Transient,
      Accepted_This_Attempt => 0,
      Source_Repeatable     => True,
      Identity_Stable       => True,
      Attempt_Number        => 1,
      Max_Attempts          => 3,
      Cancelled             => False,
      Enabled               => True,
      Local_Error           => False,
      Duplicate_Risk_Ack    => False);

   procedure Test_Retry_Transient_Eligible (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : constant Sub.Retry_Inputs := Base_Inputs;
   begin
      Assert (Sub.Classify_Retry (In_R) = Sub.Retry_Eligible,
              "definite transient non-acceptance is retry-eligible");
   end Test_Retry_Transient_Eligible;

   procedure Test_Retry_Unknown_Refused (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : Sub.Retry_Inputs := Base_Inputs;
   begin
      In_R.Confidence := Txn.Outcome_Unknown;
      In_R.Accepted_This_Attempt := 1;
      Assert (Sub.Classify_Retry (In_R) = Sub.Stop_Unknown,
              "unknown acceptance is never retried by default");
   end Test_Retry_Unknown_Refused;

   procedure Test_Retry_Unknown_With_Ack (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : Sub.Retry_Inputs := Base_Inputs;
   begin
      In_R.Confidence := Txn.Outcome_Unknown;
      In_R.Accepted_This_Attempt := 1;
      In_R.Duplicate_Risk_Ack := True;
      Assert (Sub.Classify_Retry (In_R) = Sub.Retry_Eligible,
              "unknown may retry only with the duplicate-risk acknowledgement");
   end Test_Retry_Unknown_With_Ack;

   procedure Test_Retry_Partial_Refused (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : Sub.Retry_Inputs := Base_Inputs;
   begin
      In_R.Accepted_This_Attempt := 1;
      Assert (Sub.Classify_Retry (In_R) = Sub.Stop_Partial,
              "a partial success is never retried wholesale");
   end Test_Retry_Partial_Refused;

   procedure Test_Retry_Permanent_Refused (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : Sub.Retry_Inputs := Base_Inputs;
   begin
      In_R.Confidence := Txn.Outcome_Not_Accepted_Permanent;
      Assert (Sub.Classify_Retry (In_R) = Sub.Stop_Permanent,
              "a permanent rejection is never retried");
   end Test_Retry_Permanent_Refused;

   procedure Test_Retry_Delivered_Refused (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : Sub.Retry_Inputs := Base_Inputs;
   begin
      In_R.Confidence := Txn.Outcome_Accepted;
      In_R.Accepted_This_Attempt := 1;
      Assert (Sub.Classify_Retry (In_R) = Sub.Stop_Delivered,
              "a delivered message is never retried");
   end Test_Retry_Delivered_Refused;

   procedure Test_Retry_Nonrepeatable_Refused (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : Sub.Retry_Inputs := Base_Inputs;
   begin
      In_R.Source_Repeatable := False;
      Assert (Sub.Classify_Retry (In_R) = Sub.Stop_Nonrepeatable,
              "a single-use source is not retried without spooling");
   end Test_Retry_Nonrepeatable_Refused;

   procedure Test_Retry_Unstable_Identity (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : Sub.Retry_Inputs := Base_Inputs;
   begin
      In_R.Identity_Stable := False;
      Assert (Sub.Classify_Retry (In_R) = Sub.Stop_Unstable_Identity,
              "an unstable message identity is not retried");
   end Test_Retry_Unstable_Identity;

   procedure Test_Retry_Attempt_Limit (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : Sub.Retry_Inputs := Base_Inputs;
   begin
      In_R.Attempt_Number := 3;
      In_R.Max_Attempts := 3;
      Assert (Sub.Classify_Retry (In_R) = Sub.Stop_Attempt_Limit,
              "the attempt limit is respected");
   end Test_Retry_Attempt_Limit;

   procedure Test_Retry_Cancelled (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : Sub.Retry_Inputs := Base_Inputs;
   begin
      In_R.Cancelled := True;
      Assert (Sub.Classify_Retry (In_R) = Sub.Stop_Cancelled,
              "cancellation stops retry");
   end Test_Retry_Cancelled;

   procedure Test_Retry_Local_Error (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : Sub.Retry_Inputs := Base_Inputs;
   begin
      In_R.Local_Error := True;
      Assert (Sub.Classify_Retry (In_R) = Sub.Stop_Local_Error,
              "an invalid local preparation is never retried");
   end Test_Retry_Local_Error;

   procedure Test_Retry_Disabled (T : in out Fixture) is
      pragma Unreferenced (T);
      In_R : Sub.Retry_Inputs := Base_Inputs;
   begin
      In_R.Enabled := False;
      Assert (Sub.Classify_Retry (In_R) = Sub.Stop_Not_Enabled,
              "auto-retry disabled by policy stops retry");
   end Test_Retry_Disabled;

   procedure Test_Retry_Backoff_Bounded (T : in out Fixture) is
      pragma Unreferenced (T);
      P : constant Cfg.Retry_Policy := Cfg.Default_Retry_Policy;
   begin
      Assert (Cfg.Delay_Before_Attempt (P, 1) = 0.0,
              "the first attempt has no delay");
      Assert (Cfg.Delay_Before_Attempt (P, 2) = P.Base_Delay,
              "the second attempt waits the base delay");
      Assert (Cfg.Delay_Before_Attempt (P, 3) = P.Base_Delay * 2,
              "the third attempt waits base * multiplier");
      Assert (Cfg.Delay_Before_Attempt (P, 100) <= P.Max_Delay,
              "the backoff is capped at the maximum delay");
   end Test_Retry_Backoff_Bounded;

   ---------------------------------------------------------------------------
   --  CFG-*: convenience defaults and contradictions
   ---------------------------------------------------------------------------

   --  Attach a full-capability runtime and finalize.
   function Finalize_Full (B : in out Cfg.Configuration_Builder)
      return Cfg.Configuration_Result
   is
      RT : constant Cfg.Client_Runtime :=
        Cfg.Make_Runtime
          (Random => Test_RNG'Access, Capabilities => Bk.Full_Capabilities);
   begin
      Cfg.Set_Runtime (B, RT);
      return Cfg.Finalize (B);
   end Finalize_Full;

   procedure Test_Cfg_Starttls_Defaults (T : in out Fixture) is
      pragma Unreferenced (T);
      B  : Cfg.Configuration_Builder :=
        Cfg.Starttls_Submission ("smtp.example.com", "client.example");
      CR : constant Cfg.Configuration_Result := Finalize_Full (B);
      C  : Cfg.Client_Configuration;
   begin
      Assert (Cfg.Is_Success (CR), "starttls config finalizes");
      C := Cfg.Value (CR);
      Assert (Net.Endpoint_Port (Cfg.Endpoint (C)) = 587,
              "default submission port is 587");
      Assert (Cfg.Starttls_Policy (C) = Tls.Required,
              "STARTTLS is required");
      Assert (Tls.Verifies_Peer (Cfg.Tls_Settings (C))
              and then Tls.Verifies_Hostname (Cfg.Tls_Settings (C)),
              "peer and hostname verification are on");
      Assert (Tls.Min_Version (Cfg.Tls_Settings (C)) = Tls.Tls_1_2,
              "minimum TLS version is 1.2");
      Assert (Cfg.Auto_Authenticate (C),
              "authentication is enabled");
      Assert (not Cfg.Protocol (C).Allow_Helo_Fallback,
              "HELO fallback is disabled");
      Assert (Cfg.Session_Reuse (C) = Cfg.Bounded_Reuse,
              "session reuse is bounded");
      Assert (not Cfg.Pool (C).Enabled, "pooling is disabled by default");
      Assert (not Spl.Is_Permitted (Cfg.Spool (C)),
              "spooling is disabled by default");
      Assert (not Cfg.Has_Unsafe_Choices (C),
              "the secure config carries no unsafe choice");
   end Test_Cfg_Starttls_Defaults;

   procedure Test_Cfg_Implicit_Defaults (T : in out Fixture) is
      pragma Unreferenced (T);
      B  : Cfg.Configuration_Builder :=
        Cfg.Implicit_Tls_Submission ("smtp.example.com", "client.example");
      CR : constant Cfg.Configuration_Result := Finalize_Full (B);
      C  : Cfg.Client_Configuration;
   begin
      Assert (Cfg.Is_Success (CR), "implicit-tls config finalizes");
      C := Cfg.Value (CR);
      Assert (Net.Endpoint_Port (Cfg.Endpoint (C)) = 465,
              "default implicit-TLS port is 465");
      Assert (Net.Endpoint_Security (Cfg.Endpoint (C)) = Net.Implicit_Tls,
              "endpoint security is implicit TLS");
      Assert (Tls.Verifies_Peer (Cfg.Tls_Settings (C)),
              "peer verification is on");
      Assert (Tls.Min_Version (Cfg.Tls_Settings (C)) = Tls.Tls_1_2,
              "minimum TLS version is 1.2");
   end Test_Cfg_Implicit_Defaults;

   procedure Test_Cfg_Relay_Requires_Ack (T : in out Fixture) is
      pragma Unreferenced (T);
      B  : Cfg.Configuration_Builder :=
        Cfg.Unauthenticated_Relay
          ("relay.example.com", "client.example", 25, Net.Plaintext,
           Cfg.Acknowledge_Unauthenticated_Relay);
      CR : constant Cfg.Configuration_Result := Finalize_Full (B);
   begin
      Assert (Cfg.Is_Success (CR), "acknowledged plaintext relay finalizes");
      Assert (not Cfg.Auto_Authenticate (Cfg.Value (CR)),
              "an unauthenticated relay does not authenticate");
   end Test_Cfg_Relay_Requires_Ack;

   function Fault_Of (F : Cfg.Config_Fault) return String is (F'Image);

   procedure Assert_Fault
     (CR : Cfg.Configuration_Result; Want : Cfg.Config_Fault; Msg : String) is
   begin
      Assert (not Cfg.Is_Success (CR), Msg & " (must be rejected)");
      Assert (Cfg.Fault (CR) = Want,
              Msg & ": got " & Fault_Of (Cfg.Fault (CR)));
   end Assert_Fault;

   procedure Test_Cfg_Starttls_On_Implicit (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint
           ("h.example", 465, Net.Implicit_Tls, "client.example"));
      Cfg.Set_Tls
        (B, Tls.Make_Settings (Security => Net.Implicit_Tls),
         Starttls => Tls.Required);
      Assert_Fault
        (Finalize_Full (B), Cfg.Starttls_Required_With_Implicit_Tls,
         "STARTTLS required on an implicit-TLS endpoint");
   end Test_Cfg_Starttls_On_Implicit;

   procedure Test_Cfg_Missing_Tls_For_Implicit (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint
           ("h.example", 465, Net.Implicit_Tls, "client.example"));
      Cfg.Set_Tls
        (B, Tls.Make_Settings (Security => Net.Starttls), Starttls => Tls.Disabled);
      Assert_Fault
        (Finalize_Full (B), Cfg.Missing_Tls_For_Implicit,
         "implicit-TLS endpoint with non-implicit TLS settings");
   end Test_Cfg_Missing_Tls_For_Implicit;

   procedure Test_Cfg_Auth_Over_Plaintext (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint
           ("h.example", 25, Net.Plaintext, "client.example"));
      Cfg.Set_Authentication (B, Auto => True);
      Assert_Fault
        (Finalize_Full (B), Cfg.Auth_Over_Plaintext_Not_Permitted,
         "authentication over plaintext without the permission");
   end Test_Cfg_Auth_Over_Plaintext;

   procedure Test_Cfg_Auth_Over_Plaintext_Permitted (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint
           ("h.example", 25, Net.Plaintext, "client.example"));
      Cfg.Set_Authentication
        (B, Auto => True,
         Permission => U.Permit_Plaintext_Authentication);
      declare
         CR : constant Cfg.Configuration_Result := Finalize_Full (B);
      begin
         Assert (Cfg.Is_Success (CR),
                 "explicit permission allows auth over plaintext");
         Assert (U.Contains (Cfg.Unsafe_Choices (Cfg.Value (CR)),
                             U.Plaintext_Authentication_Permitted),
                 "the plaintext-auth choice is surfaced");
      end;
   end Test_Cfg_Auth_Over_Plaintext_Permitted;

   procedure Test_Cfg_Require_Bdat_No_Chunking (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
      P : Cfg.Protocol_Policy := Cfg.Default_Protocol_Policy;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint ("h.example", 25, Net.Plaintext, "c.example"));
      P.Require_Bdat := True;
      P.Chunking := Cfg.Chunk_Disabled;
      Cfg.Set_Protocol (B, P);
      Assert_Fault
        (Finalize_Full (B), Cfg.Require_Bdat_While_Chunking_Disabled,
         "Require_Bdat while chunking disabled");
   end Test_Cfg_Require_Bdat_No_Chunking;

   procedure Test_Cfg_Binarymime_No_Bdat (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
      P : Cfg.Protocol_Policy := Cfg.Default_Protocol_Policy;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint ("h.example", 25, Net.Plaintext, "c.example"));
      P.Require_Binarymime := True;
      P.Allow_Bdat := False;
      Cfg.Set_Protocol (B, P);
      Assert_Fault
        (Finalize_Full (B), Cfg.Binarymime_While_Bdat_Prohibited,
         "BINARYMIME while BDAT prohibited");
   end Test_Cfg_Binarymime_No_Bdat;

   procedure Test_Cfg_Smtputf8_Helo_Only (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
      P : Cfg.Protocol_Policy := Cfg.Default_Protocol_Policy;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint ("h.example", 25, Net.Plaintext, "c.example"));
      P.Smtputf8 := Cfg.Utf8_Required;
      P.Ehlo_Required := False;
      Cfg.Set_Protocol (B, P);
      Assert_Fault
        (Finalize_Full (B), Cfg.Smtputf8_Required_Under_Helo_Only,
         "SMTPUTF8 required under HELO-only operation");
   end Test_Cfg_Smtputf8_Helo_Only;

   procedure Test_Cfg_Dsn_Required_Omitted (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
      P : Txn.Transaction_Policy := Txn.Default_Policy;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint ("h.example", 25, Net.Plaintext, "c.example"));
      P.On_Missing_Dsn := Txn.Omit_Dsn_With_Warning;
      Cfg.Set_Transaction_Policy (B, P, Require_Dsn => True);
      Assert_Fault
        (Finalize_Full (B), Cfg.Dsn_Required_But_Omitted,
         "DSN required but a policy would omit it");
   end Test_Cfg_Dsn_Required_Omitted;

   procedure Test_Cfg_Retry_Above_Limit (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
      P : Cfg.Retry_Policy := Cfg.Default_Retry_Policy;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint ("h.example", 25, Net.Plaintext, "c.example"));
      P.Max_Attempts := 6;  --  Normal defaults cap retries at 5
      Cfg.Set_Retry (B, P);
      Assert_Fault
        (Finalize_Full (B), Cfg.Retry_Limit_Above_Resource_Limit,
         "retry limit above the resource limit");
   end Test_Cfg_Retry_Above_Limit;

   procedure Test_Cfg_Retry_Nonrepeatable_No_Spool (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
      P : Cfg.Retry_Policy := Cfg.Default_Retry_Policy;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint ("h.example", 25, Net.Plaintext, "c.example"));
      P.Allow_Nonrepeatable := True;
      Cfg.Set_Retry (B, P);
      Assert_Fault
        (Finalize_Full (B), Cfg.Retry_Nonrepeatable_Without_Spool,
         "retry-of-nonrepeatable without a permitted spool");
   end Test_Cfg_Retry_Nonrepeatable_No_Spool;

   procedure Test_Cfg_Exact_Size_No_Spool (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
      P : Cfg.Protocol_Policy := Cfg.Default_Protocol_Policy;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint ("h.example", 25, Net.Plaintext, "c.example"));
      P.Require_Exact_Size := True;
      Cfg.Set_Protocol (B, P);
      Assert_Fault
        (Finalize_Full (B), Cfg.Exact_Size_Single_Use_Without_Spool,
         "exact-size requirement without a permitted spool");
   end Test_Cfg_Exact_Size_No_Spool;

   procedure Test_Cfg_Pool_Without_Reuse (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint ("h.example", 25, Net.Plaintext, "c.example"));
      Cfg.Set_Session_Reuse (B, Cfg.Reuse_Disabled);
      Cfg.Set_Pool (B, (Enabled => True, Shared => True));
      Assert_Fault
        (Finalize_Full (B), Cfg.Pool_Without_Reuse,
         "pool enabled while reuse disabled");
   end Test_Cfg_Pool_Without_Reuse;

   procedure Test_Cfg_Nonshareable_Provider (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
      RT : constant Cfg.Client_Runtime :=
        Cfg.Make_Runtime
          (Random => Test_RNG'Access, Capabilities => Bk.Full_Capabilities,
           Provider_Shareable => False);
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint ("h.example", 25, Net.Plaintext, "c.example"));
      Cfg.Set_Pool (B, (Enabled => True, Shared => True));
      Cfg.Set_Runtime (B, RT);
      Assert_Fault
        (Cfg.Finalize (B), Cfg.Nonshareable_Provider_In_Shared_Pool,
         "a non-shareable provider in a shared pool");
   end Test_Cfg_Nonshareable_Provider;

   procedure Test_Cfg_Revocation_Unsupported (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
      Caps : Bk.Backend_Capabilities := Bk.Full_Capabilities;
      RT : Cfg.Client_Runtime;
   begin
      Caps.Revocation_Checks := False;
      RT := Cfg.Make_Runtime (Random => Test_RNG'Access, Capabilities => Caps);
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint ("h.example", 587, Net.Starttls, "c.example"));
      Cfg.Set_Tls
        (B, Tls.Make_Settings (Security => Net.Starttls),
         Starttls => Tls.Required, Require_Revocation => True);
      Cfg.Set_Runtime (B, RT);
      Assert_Fault
        (Cfg.Finalize (B), Cfg.Revocation_Unsupported_By_Backend,
         "required revocation unsupported by the backend");
   end Test_Cfg_Revocation_Unsupported;

   procedure Test_Cfg_Verification_Off_Traceable (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
   begin
      Cfg.Set_Endpoint
        (B, Net.Make_Endpoint ("h.example", 587, Net.Starttls, "c.example"));
      Cfg.Set_Tls
        (B, Tls.Unsafe.Settings_Without_Verification (Security => Net.Starttls),
         Starttls => Tls.Required);
      declare
         CR : constant Cfg.Configuration_Result := Finalize_Full (B);
      begin
         Assert (Cfg.Is_Success (CR),
                 "verification-off is accepted only via the unsafe choice");
         Assert (U.Contains (Cfg.Unsafe_Choices (Cfg.Value (CR)),
                             U.Tls_Without_Verification),
                 "the TLS-without-verification choice is surfaced");
         Assert (Cfg.Has_Unsafe_Choices (Cfg.Value (CR)),
                 "the config reports it carries unsafe choices");
      end;
   end Test_Cfg_Verification_Off_Traceable;

   procedure Test_Cfg_No_Endpoint (T : in out Fixture) is
      pragma Unreferenced (T);
      B : Cfg.Configuration_Builder := Cfg.New_Builder;
   begin
      Assert_Fault
        (Finalize_Full (B), Cfg.No_Endpoint, "no endpoint configured");
   end Test_Cfg_No_Endpoint;

   ---------------------------------------------------------------------------
   --  UNSAFE-*: tokens and consolidation
   ---------------------------------------------------------------------------

   procedure Test_Unsafe_Proxy_Consolidation (T : in out Fixture) is
      pragma Unreferenced (T);
      Insecure : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings
          (Kind => Px.Http_Connect, Host => "proxy.example", Port => 8080,
           Auth => Px.Username_Password, Username => "u", Password => "p",
           Allow_Basic_Over_Cleartext => True);
      Secure : constant Px.Proxy_Settings :=
        Px.Make_Proxy_Settings
          (Kind => Px.Http_Connect, Host => "proxy.example", Port => 8080);
   begin
      Assert (Px.Allows_Basic_Over_Cleartext (Insecure),
              "the opt-in still reads through the accessor");
      Assert (U.Contains (Px.Unsafe_Choices (Insecure),
                          U.Proxy_Basic_Over_Cleartext),
              "the proxy opt-in is a traceable unsafe choice");
      Assert (U.Is_Empty (Px.Unsafe_Choices (Secure)),
              "a secure proxy records no unsafe choice");
   end Test_Unsafe_Proxy_Consolidation;

   procedure Test_Unsafe_Tokens (T : in out Fixture) is
      pragma Unreferenced (T);
      Dup  : constant U.Duplicate_Risk_Retry :=
        U.Acknowledge_Duplicate_Risk_Retry;
      Plain : constant U.Plaintext_Auth_Permission :=
        U.Permit_Plaintext_Authentication;
      Raw  : constant U.Trusted_Raw_Message_Assertion :=
        U.Declare_Trusted_Raw_Message;
   begin
      Assert (not U.Is_Acknowledged (U.No_Duplicate_Risk_Retry),
              "the default duplicate-risk token is not acknowledged");
      Assert (U.Is_Acknowledged (Dup)
              and then U.Contains (U.Choices (Dup),
                                   U.Duplicate_Risk_Retry_Acknowledged),
              "the duplicate-risk token records its choice");
      Assert (U.Is_Permitted (Plain)
              and then U.Contains (U.Choices (Plain),
                                   U.Plaintext_Authentication_Permitted),
              "the plaintext-auth token records its choice");
      Assert (U.Is_Trusted (Raw)
              and then U.Contains (U.Choices (Raw), U.Trusted_Raw_Message),
              "the trusted-raw-message token records its choice");
   end Test_Unsafe_Tokens;

   ---------------------------------------------------------------------------
   --  DR-*: the default random backend
   ---------------------------------------------------------------------------

   procedure Test_Default_Random (T : in out Fixture) is
      pragma Unreferenced (T);
      RNG : DR.Os_Random_Source := DR.Make;
      A1  : Octet_Array (1 .. 32) := [others => 0];
      A2  : Octet_Array (1 .. 32) := [others => 0];
   begin
      RNG.Fill (A1);
      RNG.Fill (A2);
      Assert (A1 /= A2, "two 32-byte fills differ");
      Assert (DR.Capabilities (RNG).Secure_Random,
              "the backend reports secure random available");
   end Test_Default_Random;

   ---------------------------------------------------------------------------
   --  SUBMIT-*: end-to-end via the scripted server
   ---------------------------------------------------------------------------

   procedure Test_Submit_Success (T : in out Fixture) is
      pragma Unreferenced (T);
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "mail.example.com ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "2.1.0 ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "2.1.5 ok"))
        & SS.On_Data
            (SS.Prefix ("DATA"), SS.Line (354, "go"),
             SS.Line (250, "2.0.0 accepted"))
        & SS.On_Command (SS.Prefix ("QUIT"), SS.Line (221, "bye"));
      Body_Bytes : aliased constant Octet_Array :=
        Bytes ("From: alice@example.com" & CRLF & "To: bob@example.com" & CRLF
               & CRLF & "Hello");
      Source : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Simple_Plan;
      Envl   : constant Env.Envelope := Simple_Envelope (1);
   begin
      SS.Open (C1, Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Sub.Submit
        (Relay_Config (Rslv'Access, Cnr'Access), Envl, Plan, Source, Ctx,
         Result);
      Assert (Sub.Is_Success (Result), "one-shot submit succeeds");
      Assert (Sub.Outcome (Result) = Sub.Sub_Accepted, "outcome accepted");
      Assert (Sub.Confidence (Result) = Confirmed_Accepted,
              "delivery confidence confirmed-accepted");
      Assert (Sub.Attempt_Count (Result) = 1, "one attempt recorded");
      Assert (Sub.Attempt_Decision (Result, 1) = Sub.Stop_Delivered,
              "the driver stopped because the message was delivered");
      Assert (Sub.Recipient_Result_Count (Result) = 1, "one recipient result");
      Assert (Sub.Recipient_Outcome (Result, 1).Status = Txn.Accepted,
              "the recipient was accepted");
   end Test_Submit_Success;

   procedure Test_Submit_Transient_Then_Success (T : in out Fixture) is
      pragma Unreferenced (T);
      C1, C2 : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Script1 : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command
            (SS.Prefix ("MAIL FROM:"), SS.Line (451, "4.3.0 try later"));
      Script2 : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Data
            (SS.Prefix ("DATA"), SS.Line (354, "go"), SS.Line (250, "ok"));
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hi");
      Source : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Simple_Plan;
      Envl   : constant Env.Envelope := Simple_Envelope (1);
   begin
      SS.Open (C1, Script1);
      SS.Open (C2, Script2);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Cnr.Refs (2) := TD.As_Reference (C2'Access);
      Sub.Submit
        (Relay_Config (Rslv'Access, Cnr'Access, Retry_Twice), Envl, Plan,
         Source, Ctx, Result);
      Assert (Sub.Attempt_Count (Result) = 2, "two attempts recorded");
      Assert (Sub.Attempt_Decision (Result, 1) = Sub.Retry_Eligible,
              "attempt 1 (transient) was retry-eligible");
      Assert (Sub.Is_Success (Result), "the retry succeeded");
      Assert (Sub.Outcome (Result) = Sub.Sub_Accepted, "final outcome accepted");
   end Test_Submit_Transient_Then_Success;

   procedure Test_Submit_Unknown_Not_Retried (T : in out Fixture) is
      pragma Unreferenced (T);
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Data
            (SS.Prefix ("DATA"), SS.Line (354, "go"), "", Then_Close => True);
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hi");
      Source : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Simple_Plan;
      Envl   : constant Env.Envelope := Simple_Envelope (1);
   begin
      SS.Open (C1, Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Sub.Submit
        (Relay_Config (Rslv'Access, Cnr'Access, Retry_Twice), Envl, Plan,
         Source, Ctx, Result);
      Assert (Sub.Attempt_Count (Result) = 1,
              "an unknown acceptance is NOT retried (one attempt only)");
      Assert (Sub.Outcome (Result) = Sub.Sub_Unknown, "outcome unknown");
      Assert (Sub.Confidence (Result) = Unknown, "confidence unknown");
      Assert (Sub.Attempt_Decision (Result, 1) = Sub.Stop_Unknown,
              "the driver refused to retry after unknown acceptance");
   end Test_Submit_Unknown_Not_Retried;

   procedure Test_Submit_Unknown_With_Dup_Ack (T : in out Fixture) is
      pragma Unreferenced (T);
      C1, C2 : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Config : Cfg.Client_Configuration;
      Script1 : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Data
            (SS.Prefix ("DATA"), SS.Line (354, "go"), "", Then_Close => True);
      Script2 : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Data
            (SS.Prefix ("DATA"), SS.Line (354, "go"), SS.Line (250, "ok"));
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hi");
      Source : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Simple_Plan;
      Envl   : constant Env.Envelope := Simple_Envelope (1);
   begin
      SS.Open (C1, Script1);
      SS.Open (C2, Script2);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Cnr.Refs (2) := TD.As_Reference (C2'Access);
      Config := Relay_Config (Rslv'Access, Cnr'Access, Retry_Thrice_Dup);
      Sub.Submit (Config, Envl, Plan, Source, Ctx, Result);
      Assert (Sub.Attempt_Count (Result) = 2,
              "with the duplicate-risk ack the unknown IS retried");
      Assert (U.Contains (Sub.Unsafe_Choices (Result),
                          U.Duplicate_Risk_Retry_Acknowledged),
              "the unsafe duplicate-risk choice is surfaced in the result");
   end Test_Submit_Unknown_With_Dup_Ack;

   procedure Test_Submit_Partial_Not_Retried (T : in out Fixture) is
      pragma Unreferenced (T);
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "r1 ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (450, "r2 later"))
        & SS.On_Data
            (SS.Prefix ("DATA"), SS.Line (354, "go"), SS.Line (250, "ok"));
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hi");
      Source : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Simple_Plan;
      Envl   : constant Env.Envelope := Simple_Envelope (2);
   begin
      SS.Open (C1, Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Sub.Submit
        (Relay_Config (Rslv'Access, Cnr'Access, Retry_Twice), Envl, Plan,
         Source, Ctx, Result);
      Assert (Sub.Attempt_Count (Result) = 1,
              "a partial success is not retried wholesale");
      Assert (Sub.Outcome (Result) = Sub.Sub_Partial, "outcome partial");
      Assert (Sub.Recipient_Outcome (Result, 1).Status = Txn.Accepted,
              "recipient 1 accepted");
      Assert (Sub.Recipient_Outcome (Result, 2).Status = Txn.Temp_Rejected,
              "recipient 2 temporarily rejected");
   end Test_Submit_Partial_Not_Retried;

   procedure Test_Submit_Permanent_Not_Retried (T : in out Fixture) is
      pragma Unreferenced (T);
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Data
            (SS.Prefix ("DATA"), SS.Line (354, "go"),
             SS.Line (550, "5.7.1 rejected"));
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hi");
      Source : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Simple_Plan;
      Envl   : constant Env.Envelope := Simple_Envelope (1);
   begin
      SS.Open (C1, Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Sub.Submit
        (Relay_Config (Rslv'Access, Cnr'Access, Retry_Twice), Envl, Plan,
         Source, Ctx, Result);
      Assert (Sub.Attempt_Count (Result) = 1,
              "a permanent rejection is not retried");
      Assert (Sub.Outcome (Result) = Sub.Sub_Not_Accepted_Permanent,
              "outcome permanent");
      Assert (Sub.Attempt_Decision (Result, 1) = Sub.Stop_Permanent,
              "the driver refused a permanent rejection");
   end Test_Submit_Permanent_Not_Retried;

   procedure Test_Submit_Single_Use_Not_Retried (T : in out Fixture) is
      pragma Unreferenced (T);
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command
            (SS.Prefix ("MAIL FROM:"), SS.Line (451, "4.3.0 later"));
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hi");
      Source : Single_Use_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Simple_Plan;
      Envl   : constant Env.Envelope := Simple_Envelope (1);
   begin
      SS.Open (C1, Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Sub.Submit
        (Relay_Config (Rslv'Access, Cnr'Access, Retry_Twice), Envl, Plan,
         Source, Ctx, Result);
      Assert (Sub.Attempt_Count (Result) = 1,
              "a single-use source is not retried without spooling");
      Assert (Sub.Attempt_Decision (Result, 1) = Sub.Stop_Nonrepeatable,
              "the driver refused a non-repeatable source");
   end Test_Submit_Single_Use_Not_Retried;

   procedure Test_Submit_Attempt_Limit (T : in out Fixture) is
      pragma Unreferenced (T);
      C1, C2 : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      function Transient_Script return SS.Script is
        (SS.Empty_Script
         & SS.Speak (SS.Line (220, "ready"))
         & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
         & SS.On_Command
             (SS.Prefix ("MAIL FROM:"), SS.Line (451, "4.3.0 later")));
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hi");
      Source : Mem.Memory_Source (Body_Bytes'Access);
      Plan   : constant Ser.Serialization_Plan := Simple_Plan;
      Envl   : constant Env.Envelope := Simple_Envelope (1);
   begin
      SS.Open (C1, Transient_Script);
      SS.Open (C2, Transient_Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Cnr.Refs (2) := TD.As_Reference (C2'Access);
      Sub.Submit
        (Relay_Config (Rslv'Access, Cnr'Access, Retry_Twice), Envl, Plan,
         Source, Ctx, Result);
      Assert (Sub.Attempt_Count (Result) = 2,
              "the attempt limit (2) is respected");
      Assert (Sub.Attempt_Decision (Result, 2) = Sub.Stop_Attempt_Limit,
              "the driver stopped at the attempt limit");
      Assert (Sub.Outcome (Result) = Sub.Sub_Not_Accepted_Transient,
              "final outcome transient non-acceptance");
   end Test_Submit_Attempt_Limit;

   procedure Test_Submit_Typed_Message (T : in out Fixture) is
      pragma Unreferenced (T);
      C1   : aliased SS.Scripted_Connection;
      Rslv : aliased Fixed_Resolver;
      Cnr  : aliased Seq_Connector;
      Ctx  : Clk.Operation_Context;
      Result : Sub.Submission_Result;
      Script : constant SS.Script :=
        SS.Empty_Script
        & SS.Speak (SS.Line (220, "ready"))
        & SS.On_Command (SS.Prefix ("EHLO"), Ehlo_Reply)
        & SS.On_Command (SS.Prefix ("MAIL FROM:"), SS.Line (250, "ok"))
        & SS.On_Command (SS.Prefix ("RCPT TO:"), SS.Line (250, "ok"))
        & SS.On_Data
            (SS.Prefix ("DATA"), SS.Line (354, "go"), SS.Line (250, "ok"));
      Body_Bytes : aliased constant Octet_Array := Bytes ("Hello world");
      Src_H : aliased Mem.Memory_Source (Body_Bytes'Access);
      Tree  : constant MIME.Build_Result :=
        MIME.Make_Discrete
          (MIME.Text_Plain, MIME.CTE_7bit, Src_H'Unchecked_Access);
      B     : M.Message_Builder := M.New_Builder;
      Clock : Fixed_Clock :=
        (D => H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      Ids   : Counting_Ids;
      Bnd   : Seq_Boundaries;
      Msg   : M.Finalized_Message;
      O     : M.Build_Outcome;
      Bo    : M.Build_Outcome;
   begin
      Assert (MIME.Is_Success (Tree), "tree ok");
      M.Set_From (B, From1 ("alice@example.com"));
      M.Add_To (B, A.From_Mailbox (Hmbox ("bob@example.com")), Bo);
      M.Set_Subject (B, H.Value (H.Make_Semantic_Text ("Hi")));
      M.Set_Date (B, H.Value (H.Make_Date (2026, H.July, 19, 10, 0, 0)));
      M.Set_Message_Id (B, H.Value (H.Make_Message_Id ("f", "example.com")));
      M.Set_Mime_Root (B, MIME.Value (Tree));
      M.Finalize (B, Clock, Ids, Bnd, Msg, O);
      Assert (M.Is_Success (O), "finalize ok");

      SS.Open (C1, Script);
      Cnr.Refs (1) := TD.As_Reference (C1'Access);
      Sub.Submit_Message
        (Relay_Config (Rslv'Access, Cnr'Access), Msg, Ctx, Result);
      Assert (Sub.Is_Success (Result), "typed-message submit succeeds");
      Assert (Sub.Recipient_Result_Count (Result) = 1,
              "the derived envelope has one recipient");
   end Test_Submit_Typed_Message;

   ---------------------------------------------------------------------------
   --  Registration
   ---------------------------------------------------------------------------

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("RETRY-001: transient is retry-eligible",
         Test_Retry_Transient_Eligible'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-002: unknown never retried by default",
         Test_Retry_Unknown_Refused'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-003: unknown retried only with ack",
         Test_Retry_Unknown_With_Ack'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-004: partial never retried wholesale",
         Test_Retry_Partial_Refused'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-005: permanent never retried",
         Test_Retry_Permanent_Refused'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-006: delivered never retried",
         Test_Retry_Delivered_Refused'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-007: non-repeatable not retried",
         Test_Retry_Nonrepeatable_Refused'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-008: unstable identity not retried",
         Test_Retry_Unstable_Identity'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-009: attempt limit respected",
         Test_Retry_Attempt_Limit'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-010: cancellation stops retry",
         Test_Retry_Cancelled'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-011: invalid local input not retried",
         Test_Retry_Local_Error'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-012: disabled policy stops retry",
         Test_Retry_Disabled'Access));
      Suite.Add_Test
        (Caller.Create ("RETRY-013: backoff schedule bounded",
         Test_Retry_Backoff_Bounded'Access));

      Suite.Add_Test
        (Caller.Create ("CFG-001: STARTTLS convenience secure defaults",
         Test_Cfg_Starttls_Defaults'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-002: implicit-TLS convenience secure defaults",
         Test_Cfg_Implicit_Defaults'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-003: unauthenticated relay needs an ack",
         Test_Cfg_Relay_Requires_Ack'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-004: STARTTLS required with implicit TLS",
         Test_Cfg_Starttls_On_Implicit'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-005: missing TLS settings for implicit TLS",
         Test_Cfg_Missing_Tls_For_Implicit'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-006: auth over plaintext refused",
         Test_Cfg_Auth_Over_Plaintext'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-007: auth over plaintext permitted + traceable",
         Test_Cfg_Auth_Over_Plaintext_Permitted'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-008: Require_Bdat while chunking disabled",
         Test_Cfg_Require_Bdat_No_Chunking'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-009: BINARYMIME while BDAT prohibited",
         Test_Cfg_Binarymime_No_Bdat'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-010: SMTPUTF8 required under HELO-only",
         Test_Cfg_Smtputf8_Helo_Only'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-011: DSN required but omitted",
         Test_Cfg_Dsn_Required_Omitted'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-012: retry limit above resource limit",
         Test_Cfg_Retry_Above_Limit'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-013: retry-of-nonrepeatable without spool",
         Test_Cfg_Retry_Nonrepeatable_No_Spool'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-014: exact size without permitted spool",
         Test_Cfg_Exact_Size_No_Spool'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-015: pool enabled while reuse disabled",
         Test_Cfg_Pool_Without_Reuse'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-016: non-shareable provider in shared pool",
         Test_Cfg_Nonshareable_Provider'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-017: required revocation unsupported",
         Test_Cfg_Revocation_Unsupported'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-018: verification-off requires the unsafe choice",
         Test_Cfg_Verification_Off_Traceable'Access));
      Suite.Add_Test
        (Caller.Create ("CFG-019: no endpoint rejected",
         Test_Cfg_No_Endpoint'Access));

      Suite.Add_Test
        (Caller.Create ("UNSAFE-001: proxy cleartext opt-in consolidated",
         Test_Unsafe_Proxy_Consolidation'Access));
      Suite.Add_Test
        (Caller.Create ("UNSAFE-002: unsafe acknowledgement tokens",
         Test_Unsafe_Tokens'Access));

      Suite.Add_Test
        (Caller.Create ("DR-001: default random backend produces bytes",
         Test_Default_Random'Access));

      Suite.Add_Test
        (Caller.Create ("SUBMIT-001: one-shot success + attempt history",
         Test_Submit_Success'Access));
      Suite.Add_Test
        (Caller.Create ("SUBMIT-002: transient retried, success on attempt 2",
         Test_Submit_Transient_Then_Success'Access));
      Suite.Add_Test
        (Caller.Create ("SUBMIT-003: unknown NOT retried",
         Test_Submit_Unknown_Not_Retried'Access));
      Suite.Add_Test
        (Caller.Create ("SUBMIT-004: unknown retried with duplicate-risk ack",
         Test_Submit_Unknown_With_Dup_Ack'Access));
      Suite.Add_Test
        (Caller.Create ("SUBMIT-005: partial success not retried wholesale",
         Test_Submit_Partial_Not_Retried'Access));
      Suite.Add_Test
        (Caller.Create ("SUBMIT-006: permanent rejection not retried",
         Test_Submit_Permanent_Not_Retried'Access));
      Suite.Add_Test
        (Caller.Create ("SUBMIT-007: single-use source not retried",
         Test_Submit_Single_Use_Not_Retried'Access));
      Suite.Add_Test
        (Caller.Create ("SUBMIT-008: attempt limit respected",
         Test_Submit_Attempt_Limit'Access));
      Suite.Add_Test
        (Caller.Create ("SUBMIT-009: typed-message submit derives envelope",
         Test_Submit_Typed_Message'Access));
   end Add_Tests;

end Submission_Tests;
