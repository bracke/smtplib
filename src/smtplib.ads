--  Smtplib -- root of the Ada 2022 SMTP client and MIME message library.
--
--  This package is the namespace root of a strictly layered ecosystem: an SMTP
--  transport and submission layer, and a message/MIME construction layer, kept
--  independent of one another. For Phase 0 the root carries only the library
--  version string; the foundational scalar domains land in Phase 1.
package Smtplib is

   pragma Pure;

   --  The released version string of the library's public API surface.
   Library_Version : constant String := "0.1.0-dev";

end Smtplib;
