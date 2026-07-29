--  SPARK proof stub for Smtplib.Protocol.Commands.
--
--  The production Smtplib.Protocol.Commands (src/smtplib-protocol-commands.ads)
--  builds immutable, serialized SMTP command values and therefore `with`s the
--  address and network layers (Smtplib.Addresses, Smtplib.Network) whose full
--  closure -- typed reverse/forward paths, EHLO identities, sockets -- is far
--  outside the arithmetic/transition proof scope. The only proven unit that
--  names this package is Smtplib.Protocol.State_Machine, and its central
--  transition validator (Evaluate and its helpers) uses a SINGLE entity: the
--  Verb enumeration, to decide command legality from the current state. This
--  stub reproduces exactly that enumeration so the state-machine transitions are
--  fully in SPARK; it carries nothing else. It is compiled ONLY by
--  spark_smtplib.gpr (spark_stubs is first on the source path), never by any
--  build that produces code, so the modelling choice cannot change run-time
--  behaviour.
package Smtplib.Protocol.Commands
  with SPARK_Mode => On
is

   pragma Preelaborate;

   --  The SMTP verbs the state machine decides legality for. Order and spelling
   --  mirror the production enumeration.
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

end Smtplib.Protocol.Commands;
