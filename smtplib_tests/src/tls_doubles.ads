--  Tls_Doubles -- a scripted TLS backend double for driving the STARTTLS
--  orchestration with NO real cryptography.
--
--  The double implements Smtplib.Tls.Tls_Backend. Its handshake is scripted to
--  succeed, to fail verification, to report an unenforceable property, or to
--  fail generically, and it can be seeded with the metadata (version, cipher,
--  channel-binding octets) a real handshake would report. On success it hands
--  back a caller-supplied Connection_Reference -- in the tests, the same
--  Scripted_Connection whose in-memory byte stream continues to model the
--  "encrypted" post-TLS exchange.
with Smtplib.Tls;
with Smtplib.Network.Connections;

with Scripted_Servers;

package Tls_Doubles is

   package Tls renames Smtplib.Tls;
   package Conns renames Smtplib.Network.Connections;
   package SS renames Scripted_Servers;

   --  How the scripted handshake behaves.
   type Handshake_Script is
     (Succeed,            --  Handshake_Ok, hand back the secured connection.
      Fail_Verification,  --  Handshake_Verification_Failed.
      Fail_Unsupported,   --  Handshake_Unsupported (backend honesty).
      Fail_Generic);      --  Handshake_Failed.

   --  The scripted TLS backend. Limited: it has identity and is never copied.
   type Scripted_Tls_Backend is limited new Tls.Tls_Backend with private;

   --  Configure the double.
   --  @param B The backend to configure.
   --  @param Secured The connection to return on a successful handshake.
   --  @param Script How the handshake behaves.
   --  @param Metadata The metadata to report (on success).
   procedure Configure
     (B        : in out Scripted_Tls_Backend;
      Secured  : Conns.Connection_Reference;
      Script   : Handshake_Script := Succeed;
      Metadata : Tls.Tls_Metadata := Tls.No_Metadata);

   overriding procedure Establish
     (Backend   : in out Scripted_Tls_Backend;
      Plaintext : Conns.Connection_Reference;
      Settings  : Tls.Tls_Settings;
      Hostname  : String;
      Context   : Conns.Operation_Context;
      Secured   : out Conns.Connection_Reference;
      Metadata  : out Tls.Tls_Metadata;
      Status    : out Tls.Handshake_Status);

   --  Whether Establish was invoked (proves the orchestration reached the
   --  backend).
   function Was_Invoked (B : Scripted_Tls_Backend) return Boolean;

   --  A Connection_Reference to a scripted connection, for wiring the double and
   --  the orchestration to the same in-memory stream.
   function As_Reference
     (C : access SS.Scripted_Connection) return Conns.Connection_Reference;

private

   type Scripted_Tls_Backend is limited new Tls.Tls_Backend with record
      Secured : Conns.Connection_Reference := null;
      Script  : Handshake_Script := Succeed;
      Meta    : Tls.Tls_Metadata := Tls.No_Metadata;
      Invoked : Boolean := False;
   end record;

   function Was_Invoked (B : Scripted_Tls_Backend) return Boolean is
     (B.Invoked);

end Tls_Doubles;
