--  Smtplib.Internal -- root of the library's internal implementation layer.
--
--  This package and its descendants are implementation detail, not part of the
--  supported public API surface. They may be depended upon by other Smtplib
--  units (MIME, serialization, authentication) but are never re-exported from a
--  public spec. The dependency-boundary audit in tools/check_smtplib keeps them
--  off the required public surface.
package Smtplib.Internal is

   pragma Pure;

end Smtplib.Internal;
