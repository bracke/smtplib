--  Support -- shared helpers for the smtplib examples.
--
--  The examples depend on smtplib ONLY. They therefore cannot use the test
--  crate's scripted server or TLS doubles; a real end-to-end send needs the
--  caller to inject concrete network + TLS backends, so the connection-oriented
--  examples are structured to run OFFLINE (a connector that never connects) and
--  to demonstrate how a Submission_Result is inspected. Every example prints
--  the reminder that a 250 is server ACCEPTANCE, not mailbox DELIVERY.
--
--  This package concentrates the boilerplate: deterministic message-part
--  providers, an offline resolver + connector, an environment-backed credential
--  provider (never a password literal), a full-capability runtime assembler,
--  and result / plan printers.
with Smtplib;
with Smtplib.Addresses;
with Smtplib.Authentication;
with Smtplib.Backends;
with Smtplib.Backends.Default_Random;
with Smtplib.Configuration;
with Smtplib.Envelopes;
with Smtplib.Extensions;
with Smtplib.Headers;
with Smtplib.Messages;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Connections;
with Smtplib.Network.Connectors;
with Smtplib.Network.Resolution;
with Smtplib.Serialization;
with Smtplib.Submission;

package Support is

   package A renames Smtplib.Addresses;
   package Auth renames Smtplib.Authentication;
   package Bk renames Smtplib.Backends;
   package Cfg renames Smtplib.Configuration;
   package Env renames Smtplib.Envelopes;
   package Ext renames Smtplib.Extensions;
   package H renames Smtplib.Headers;
   package M renames Smtplib.Messages;
   package Net renames Smtplib.Network;
   package Clk renames Smtplib.Network.Clocks;
   package Conns renames Smtplib.Network.Connections;
   package Connectors renames Smtplib.Network.Connectors;
   package Res renames Smtplib.Network.Resolution;
   package Ser renames Smtplib.Serialization;
   package Sub renames Smtplib.Submission;

   --  A persistent OS random source for building runtimes.
   Test_RNG : aliased Smtplib.Backends.Default_Random.Os_Random_Source :=
     Smtplib.Backends.Default_Random.Make;

   ---------------------------------------------------------------------------
   --  Deterministic message-part providers (no wall clock, pid, or global RNG)
   ---------------------------------------------------------------------------

   type Fixed_Clock is new M.Clock_Provider with null record;
   overriding procedure Read_Now
     (Provider : in out Fixed_Clock; Value : out H.Header_Date);

   type Fixed_Ids is new M.Message_Id_Provider with null record;
   overriding procedure Next_Message_Id
     (Provider : in out Fixed_Ids; Value : out H.Message_Id);

   type Fixed_Boundaries is new M.Boundary_Provider with record
      N : Natural := 0;
   end record;
   overriding procedure Next_Boundary
     (Provider : in out Fixed_Boundaries; Value : out M.Boundary_Delimiter);

   ---------------------------------------------------------------------------
   --  Address / envelope helpers
   ---------------------------------------------------------------------------

   --  Parse a header mailbox, e.g. "Alice <alice@example.com>" (raises on a
   --  malformed input -- examples use well-formed literals).
   function Mailbox (S : String) return A.Header_Mailbox;

   --  A single-mailbox header address, e.g. for To/Cc, from "bob@example.com".
   function Address (S : String) return A.Header_Address;

   --  Bytes of a String, as an Octet_Array (for message-source buffers).
   function Bytes (S : String) return Smtplib.Octet_Array;

   --  An envelope with one reverse path and one recipient (angle-bracketed
   --  addresses, e.g. "<alice@example.com>").
   function One_To
     (Sender, Recipient : String) return Env.Envelope;

   --  Add another recipient to an envelope (raises on a malformed address).
   function Add_To (E : Env.Envelope; Recipient : String) return Env.Envelope;

   ---------------------------------------------------------------------------
   --  Offline backends (for deterministic, no-network example runs)
   ---------------------------------------------------------------------------

   --  A resolver that always yields the loopback address.
   type Offline_Resolver is limited new Res.Resolver with null record;
   overriding procedure Resolve
     (This       : in out Offline_Resolver;
      Host       : Net.Host_Name;
      Preference : Net.Family_Preference;
      Context    : Clk.Operation_Context;
      Addresses  : out Res.Resolved_Addresses;
      Status     : out Res.Resolve_Status);

   --  A connector that never connects: it stands in for "no live server", so an
   --  example runs deterministically and shows a Connection_Failed result
   --  instead of blocking on a socket.
   type Offline_Connector is limited new Connectors.Connector with null record;
   overriding procedure Connect
     (This          : in out Offline_Connector;
      Target        : Net.Socket_Address;
      Endpoint_Info : Net.Endpoint;
      Context       : Clk.Operation_Context;
      Conn          : out Conns.Connection_Reference;
      Status        : out Connectors.Connect_Status);

   ---------------------------------------------------------------------------
   --  Environment-backed credential provider (NEVER a password literal)
   ---------------------------------------------------------------------------

   --  A credential provider that reads its secrets from the environment:
   --  SMTP_USERNAME + SMTP_PASSWORD for password mechanisms, SMTP_OAUTH_TOKEN
   --  for OAuth mechanisms. When the variables are unset it reports
   --  Credentials_Unavailable -- it never embeds a secret.
   type Env_Credentials is limited new Auth.Credential_Provider with null record;
   overriding procedure Provide
     (Provider : in out Env_Credentials;
      Request  : Auth.Credential_Request;
      Cred     : in out Auth.Credentials;
      Status   : out Auth.Provision_Status);

   ---------------------------------------------------------------------------
   --  Runtime assembly
   ---------------------------------------------------------------------------

   --  A full-capability runtime bundle wired to the offline backends, with the
   --  full declared capabilities so a secure (STARTTLS / implicit-TLS)
   --  configuration finalizes. Optional credential, diagnostic, and progress
   --  facilities may be attached.
   function Offline_Runtime
     (Resolver    : access Res.Resolver'Class;
      Connector   : access Connectors.Connector'Class;
      Provider    : access Auth.Credential_Provider'Class := null;
      Diagnostics : access Ext.Diagnostic_Sink'Class := null;
      Progress    : access Ext.Progress_Sink'Class := null)
      return Cfg.Client_Runtime;

   ---------------------------------------------------------------------------
   --  Printers
   ---------------------------------------------------------------------------

   --  Print a heading.
   procedure Heading (Title : String);

   --  Print a submission result in full: overall outcome, delivery confidence,
   --  per-recipient results, attempt history, warnings, and unsafe choices --
   --  never reduced to a Boolean. Ends with the acceptance-vs-delivery note.
   procedure Print_Result (Result : Sub.Submission_Result);

   --  Print a serialization plan's size determinacy.
   procedure Print_Plan (Plan : Ser.Serialization_Plan);

   --  The standing reminder that server acceptance is not mailbox delivery.
   procedure Acceptance_Vs_Delivery;

end Support;
