--  Smtplib.Authentication.Mechanisms -- the built-in SASL mechanism state
--  machines (section 17).
--
--  Each type here implements the pure Sasl_Mechanism interface: it turns a
--  decoded server challenge into the next client response and never touches a
--  connection (invariant AUTH-003). All cryptography is delegated to cryptolib
--  (SHA-256, HMAC-SHA-256, PBKDF2/Hi, MD5, constant-time comparison); this unit
--  implements no primitive of its own. Secret octets are read from the
--  Credentials through the wiped internal reader and scrubbed from every local
--  working buffer.
--
--  The constructors take the static per-mechanism configuration (a SCRAM client
--  nonce, channel-binding material, an OAUTHBEARER host/port); the credentials
--  are supplied per call, never stored in the mechanism.
with Smtplib.Extensions;

package Smtplib.Authentication.Mechanisms is

   --  The longest client nonce a SCRAM mechanism generates or accepts.
   Max_Nonce_Length : constant := 128;

   --  The longest channel-binding value a SCRAM-PLUS mechanism folds in.
   Max_Cbind_Length : constant := 128;

   ---------------------------------------------------------------------------
   --  PLAIN (RFC 4616)
   ---------------------------------------------------------------------------

   type Plain_Mechanism is limited new Sasl_Mechanism with private;

   --  Initialize a PLAIN mechanism.
   procedure Init (Mechanism : out Plain_Mechanism);

   overriding procedure Begin_Auth
     (Mechanism   : in out Plain_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean);

   overriding procedure Step
     (Mechanism : in out Plain_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action);

   overriding function Requires_Mutual_Auth
     (Mechanism : Plain_Mechanism) return Boolean is (False);
   overriding function Mutual_Auth_Verified
     (Mechanism : Plain_Mechanism) return Boolean is (True);

   ---------------------------------------------------------------------------
   --  LOGIN (two 334 rounds: username then password)
   ---------------------------------------------------------------------------

   type Login_Mechanism is limited new Sasl_Mechanism with private;

   --  Initialize a LOGIN mechanism.
   procedure Init (Mechanism : out Login_Mechanism);

   overriding procedure Begin_Auth
     (Mechanism   : in out Login_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean);

   overriding procedure Step
     (Mechanism : in out Login_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action);

   overriding function Requires_Mutual_Auth
     (Mechanism : Login_Mechanism) return Boolean is (False);
   overriding function Mutual_Auth_Verified
     (Mechanism : Login_Mechanism) return Boolean is (True);

   ---------------------------------------------------------------------------
   --  SCRAM-SHA-256 and SCRAM-SHA-256-PLUS (RFC 5802 / RFC 7677)
   ---------------------------------------------------------------------------

   type Scram_Mechanism is limited new Sasl_Mechanism with private;

   --  Initialize a SCRAM-SHA-256 mechanism with an explicit client nonce (the
   --  engine derives the nonce from its random source; tests pass a fixed
   --  nonce to match published vectors).
   --  @param Mechanism The mechanism to initialize.
   --  @param Client_Nonce The client nonce (printable, comma-free).
   procedure Init_Scram
     (Mechanism    : out Scram_Mechanism;
      Client_Nonce : String)
     with Pre => Client_Nonce'Length <= Max_Nonce_Length;

   --  Initialize a SCRAM-SHA-256-PLUS mechanism with the channel-binding
   --  material captured from the TLS handshake.
   --  @param Mechanism The mechanism to initialize.
   --  @param Client_Nonce The client nonce (printable, comma-free).
   --  @param Cb_Type The GS2 channel-binding type name (for example
   --     "tls-server-end-point").
   --  @param Cb_Data The channel-binding octets to fold in.
   procedure Init_Scram_Plus
     (Mechanism    : out Scram_Mechanism;
      Client_Nonce : String;
      Cb_Type      : String;
      Cb_Data      : Smtplib.Octet_Array)
     with Pre => Client_Nonce'Length <= Max_Nonce_Length
                 and then Cb_Data'Length <= Max_Cbind_Length
                 and then Cb_Type'Length <= 40;

   overriding procedure Begin_Auth
     (Mechanism   : in out Scram_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean);

   overriding procedure Step
     (Mechanism : in out Scram_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action);

   overriding function Requires_Mutual_Auth
     (Mechanism : Scram_Mechanism) return Boolean is (True);
   overriding function Mutual_Auth_Verified
     (Mechanism : Scram_Mechanism) return Boolean;

   ---------------------------------------------------------------------------
   --  XOAUTH2 (Google/Microsoft bearer-token SASL)
   ---------------------------------------------------------------------------

   type Xoauth2_Mechanism is limited new Sasl_Mechanism with private;

   --  Initialize an XOAUTH2 mechanism.
   procedure Init (Mechanism : out Xoauth2_Mechanism);

   overriding procedure Begin_Auth
     (Mechanism   : in out Xoauth2_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean);

   overriding procedure Step
     (Mechanism : in out Xoauth2_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action);

   overriding function Requires_Mutual_Auth
     (Mechanism : Xoauth2_Mechanism) return Boolean is (False);
   overriding function Mutual_Auth_Verified
     (Mechanism : Xoauth2_Mechanism) return Boolean is (True);

   ---------------------------------------------------------------------------
   --  OAUTHBEARER (RFC 7628)
   ---------------------------------------------------------------------------

   type Oauthbearer_Mechanism is limited new Sasl_Mechanism with private;

   --  Initialize an OAUTHBEARER mechanism with the optional host and port that
   --  address the protected resource.
   --  @param Mechanism The mechanism to initialize.
   --  @param Host The server host (empty to omit the host field).
   --  @param Port The server port (0 to omit the port field).
   procedure Init_Oauthbearer
     (Mechanism : out Oauthbearer_Mechanism;
      Host      : String := "";
      Port      : Natural := 0)
     with Pre => Host'Length <= Max_Identity_Length;

   overriding procedure Begin_Auth
     (Mechanism   : in out Oauthbearer_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean);

   overriding procedure Step
     (Mechanism : in out Oauthbearer_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action);

   overriding function Requires_Mutual_Auth
     (Mechanism : Oauthbearer_Mechanism) return Boolean is (False);
   overriding function Mutual_Auth_Verified
     (Mechanism : Oauthbearer_Mechanism) return Boolean is (True);

   ---------------------------------------------------------------------------
   --  CRAM-MD5 (RFC 2195) -- legacy, opt-in only
   ---------------------------------------------------------------------------

   type Cram_Md5_Mechanism is limited new Sasl_Mechanism with private;

   --  Initialize a CRAM-MD5 mechanism.
   procedure Init (Mechanism : out Cram_Md5_Mechanism);

   overriding procedure Begin_Auth
     (Mechanism   : in out Cram_Md5_Mechanism;
      Cred        : Credentials;
      Output      : out Sasl_Message;
      Has_Initial : out Boolean);

   overriding procedure Step
     (Mechanism : in out Cram_Md5_Mechanism;
      Cred      : Credentials;
      Challenge : Smtplib.Octet_Array;
      Output    : out Sasl_Message;
      Action    : out Step_Action);

   overriding function Requires_Mutual_Auth
     (Mechanism : Cram_Md5_Mechanism) return Boolean is (False);
   overriding function Mutual_Auth_Verified
     (Mechanism : Cram_Md5_Mechanism) return Boolean is (True);

   ---------------------------------------------------------------------------
   --  Nonce generation
   ---------------------------------------------------------------------------

   --  Derive a printable, comma-free SCRAM client nonce of Length characters
   --  from Random (each output character maps a random octet into a base64
   --  alphabet). The engine uses this; a test injects a fixed nonce instead.
   --  @param Random The random source.
   --  @param Length The nonce length in characters.
   --  @return The generated nonce.
   function Make_Nonce
     (Random : in out Smtplib.Extensions.Random_Source'Class;
      Length : Positive := 24) return String
     with Post => Make_Nonce'Result'Length = Length;

private

   type Login_Round is (Round_User, Round_Pass, Round_Done);

   type Scram_State is (Scram_Start, Scram_Sent_First, Scram_Sent_Final,
                        Scram_Verified, Scram_Failed);

   package Nonce_Text is new Smtplib.Text.Bounded (Max_Nonce_Length);
   package Cb_Type_Text is new Smtplib.Text.Bounded (40);

   type Plain_Mechanism is limited new Sasl_Mechanism with record
      Ready : Boolean := False;
   end record;

   type Login_Mechanism is limited new Sasl_Mechanism with record
      Round : Login_Round := Round_User;
   end record;

   subtype Cbind_Index is Natural range 0 .. Max_Cbind_Length;

   type Scram_Mechanism is limited new Sasl_Mechanism with record
      State        : Scram_State := Scram_Start;
      Is_Plus      : Boolean := False;
      Nonce        : Nonce_Text.Bounded_String := Nonce_Text.Empty;
      Cb_Type      : Cb_Type_Text.Bounded_String := Cb_Type_Text.Empty;
      Cb_Len       : Cbind_Index := 0;
      Cb_Data      : Smtplib.Octet_Array (1 .. Max_Cbind_Length) :=
        [others => 0];
      Server_Sig   : Smtplib.Octet_Array (1 .. 32) := [others => 0];
   end record;

   type Xoauth2_Mechanism is limited new Sasl_Mechanism with record
      Sent : Boolean := False;
   end record;

   type Oauthbearer_Mechanism is limited new Sasl_Mechanism with record
      Sent : Boolean := False;
      Port : Natural := 0;
      Host : Id_Text.Bounded_String := Id_Text.Empty;
   end record;

   type Cram_Md5_Mechanism is limited new Sasl_Mechanism with record
      Ready : Boolean := False;
   end record;

   overriding function Mutual_Auth_Verified
     (Mechanism : Scram_Mechanism) return Boolean is
     (Mechanism.State = Scram_Verified);

end Smtplib.Authentication.Mechanisms;
