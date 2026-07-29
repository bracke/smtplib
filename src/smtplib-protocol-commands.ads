--  Smtplib.Protocol.Commands -- typed SMTP command framing (section 45).
--
--  This is the ONLY way an SMTP command is produced: there is one constructor
--  per verb, each taking typed operands, and each yields a Command value that
--  serializes to the exact on-wire bytes "VERB args CRLF". There is no
--  constructor from a raw caller string and no arbitrary-command escape hatch,
--  so command injection is impossible by construction (section 45 forbids raw
--  SMTP command injection). Any operand text that could carry a CR, LF, or NUL
--  -- an EHLO identity, ESMTP MAIL/RCPT parameters, an AUTH mechanism or its
--  initial response -- is rejected: the constructor returns an invalid Command
--  carrying a structured error rather than an injectable line.
--
--  A Command is an immutable value. It records its verb (so the state machine
--  can decide legality without re-parsing the bytes), the exact serialized
--  octets including the terminating CRLF, and -- when construction failed -- the
--  reason. Serialization is deterministic: the same operands always produce the
--  same bytes. The hard storage ceiling Max_Command_Storage bounds every line;
--  the configurable Max_Smtp_Command_Length policy is applied by the session by
--  comparing Wire_Length, keeping this package free of the limits layer.
--
--  Task-safety: immutable and safely shareable.
with Smtplib.Addresses;
with Smtplib.Errors;
with Smtplib.Network;

package Smtplib.Protocol.Commands is

   pragma Preelaborate;

   --  The SMTP verbs this library can emit. Every command is one of these.
   type Verb is
     (Verb_Ehlo,
      Verb_Helo,
      Verb_Mail,
      Verb_Rcpt,
      Verb_Data,
      Verb_Bdat,
      Verb_Rset,
      Verb_Noop,
      Verb_Quit,
      Verb_Starttls,
      Verb_Auth);

   --  The hard compile-time ceiling on a serialized command line, terminator
   --  included. RFC 5321 caps a plain command line at 512 octets, but SMTPUTF8
   --  paths and long ESMTP parameters can exceed that; this ceiling is generous
   --  yet fixed, so a command never grows without bound (invariant CORE-003).
   Max_Command_Storage : constant := 4_096;

   --  An immutable, serialized SMTP command.
   type Command is private;

   ---------------------------------------------------------------------------
   --  Inspection
   ---------------------------------------------------------------------------

   --  Whether the command was constructed successfully. An invalid command has
   --  no wire form and carries an error instead.
   --  @param C The command to inspect.
   --  @return True when C serialized cleanly.
   function Is_Valid (C : Command) return Boolean;

   --  The verb of a valid command.
   --  @param C The command to inspect.
   --  @return The verb C carries.
   function Verb_Of (C : Command) return Verb
     with Pre => Is_Valid (C);

   --  The failure reason of an invalid command.
   --  @param C The command to inspect.
   --  @return The structured error explaining why construction failed.
   function Error_Of (C : Command) return Smtplib.Errors.Error
     with Pre => not Is_Valid (C);

   --  The exact on-wire octets of a valid command, terminating CRLF included.
   --  @param C The command to inspect.
   --  @return The serialized command bytes.
   function Wire (C : Command) return Smtplib.Octet_Array
     with Pre => Is_Valid (C);

   --  The length in octets of the wire form (0 for an invalid command). The
   --  session compares this against the configured Max_Smtp_Command_Length.
   --  @param C The command to inspect.
   --  @return The serialized length including CRLF.
   function Wire_Length (C : Command) return Natural;

   --  The command line as text, WITHOUT the terminating CRLF -- for logging and
   --  for matching against a scripted server. Only valid commands have an image.
   --  @param C The command to inspect.
   --  @return The command line text (no CRLF).
   function Image (C : Command) return String
     with Pre => Is_Valid (C);

   ---------------------------------------------------------------------------
   --  Constructors (one per verb; each validates and serializes)
   ---------------------------------------------------------------------------

   --  EHLO with the client's announced identity.
   --  @param Identity The EHLO identity (a domain or address literal).
   --  @return The EHLO command, or an invalid command on a bad identity.
   function Ehlo (Identity : Smtplib.Network.Ehlo_Identity) return Command;

   --  HELO fallback with the client's announced identity.
   --  @param Identity The HELO identity.
   --  @return The HELO command, or an invalid command on a bad identity.
   function Helo (Identity : Smtplib.Network.Ehlo_Identity) return Command;

   --  MAIL FROM with a typed reverse path and optional ESMTP parameters (for
   --  example "SIZE=4096 BODY=8BITMIME"). Parameters must contain no CR/LF/NUL.
   --  @param Sender The reverse path ("<>" or "<local@domain>").
   --  @param Parameters Space-separated ESMTP parameters, or empty.
   --  @return The MAIL command, or an invalid command on bad parameters.
   function Mail
     (Sender     : Smtplib.Addresses.Reverse_Path;
      Parameters : String := "") return Command;

   --  RCPT TO with a typed forward path and optional ESMTP parameters (for
   --  example a DSN "NOTIFY=" clause). Parameters must contain no CR/LF/NUL.
   --  @param Recipient The forward path ("<local@domain>").
   --  @param Parameters Space-separated ESMTP parameters, or empty.
   --  @return The RCPT command, or an invalid command on bad parameters.
   function Rcpt
     (Recipient  : Smtplib.Addresses.Forward_Path;
      Parameters : String := "") return Command;

   --  DATA, opening the message-transfer phase.
   --  @return The DATA command.
   function Data return Command;

   --  BDAT with a declared chunk length and an optional LAST marker.
   --  @param Length The exact octet length of the chunk that follows.
   --  @param Last Whether this is the final chunk ("BDAT n LAST").
   --  @return The BDAT command.
   function Bdat
     (Length : Smtplib.Octet_Count; Last : Boolean := False) return Command;

   --  RSET, abandoning any pending transaction.
   --  @return The RSET command.
   function Rset return Command;

   --  NOOP, a no-operation keepalive.
   --  @return The NOOP command.
   function Noop return Command;

   --  QUIT, ending the session.
   --  @return The QUIT command.
   function Quit return Command;

   --  STARTTLS, requesting an in-band TLS upgrade.
   --  @return The STARTTLS command.
   function Starttls return Command;

   --  AUTH with a mechanism name and an optional initial response. The
   --  mechanism and response must contain no CR/LF/NUL; the response is expected
   --  to be base64 (or "=" for an empty initial response) and is passed through
   --  verbatim. Both are rejected if they carry a control character.
   --  @param Mechanism The SASL mechanism name (for example "PLAIN").
   --  @param Initial_Response The optional initial response token.
   --  @param Has_Initial Whether Initial_Response is present.
   --  @return The AUTH command, or an invalid command on bad text.
   function Auth
     (Mechanism        : String;
      Initial_Response : String := "";
      Has_Initial      : Boolean := False) return Command;

private

   subtype Storage_Index is Positive range 1 .. Max_Command_Storage;
   subtype Storage_Length is Natural range 0 .. Max_Command_Storage;

   type Command is record
      Ok    : Boolean := False;
      Kind  : Verb := Verb_Noop;
      Len   : Storage_Length := 0;
      Bytes : Smtplib.Octet_Array (Storage_Index) := [others => 0];
      Err   : Smtplib.Errors.Error;
   end record;

   function Is_Valid (C : Command) return Boolean is (C.Ok);
   function Verb_Of (C : Command) return Verb is (C.Kind);
   function Error_Of (C : Command) return Smtplib.Errors.Error is (C.Err);
   function Wire (C : Command) return Smtplib.Octet_Array is
     (C.Bytes (1 .. C.Len));
   function Wire_Length (C : Command) return Natural is (C.Len);

end Smtplib.Protocol.Commands;
