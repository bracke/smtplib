--  Smtplib.Headers.Unsafe -- the single, isolated escape hatch for injecting
--  one prevalidated opaque header field (sections 18 and 45).
--
--  This is the only way to place a field the library does not model into a
--  header set. The caller asserts the field is already valid; even so, the
--  operation still validates it -- it is NOT a raw-line API. A field that
--  carries a bare CR, a bare LF, a NUL, any other control character, that is
--  malformed UTF-8, that packs more than one complete field (a whole-header
--  block, or a folded continuation), that has an empty or malformed name, or
--  that exceeds the size limit is rejected with a structured error, exactly as
--  the safe layers would reject it.
--
--  Adding an opaque field marks the resulting header set
--  transformation-restricted (Is_Transformation_Restricted becomes True) and
--  records the Opaque_Prevalidated_Header_Field unsafe choice, so every later
--  phase can see that the message carries content the library cannot reason
--  about and can refrain from transformations it cannot prove safe. This
--  isolation -- a dedicated child package, one operation, still fully validated
--  -- keeps the unsafe surface small and traceable.
package Smtplib.Headers.Unsafe is

   pragma Preelaborate;

   --  Add one prevalidated opaque field, expressed as a single complete but
   --  unfolded "Name: value" field with no trailing line break. The field is
   --  stored verbatim; its value is treated as opaque and is never parsed.
   --  @param Set The header set to extend.
   --  @param Field The complete field text ("Name: value"), with no CR, LF, or
   --     other control character, and no more than one field.
   --  @return The extended, transformation-restricted set, or a failure. Message
   --     keys: smtplib.header.opaque-empty, smtplib.header.opaque-line-break,
   --     smtplib.header.opaque-control-character, smtplib.header.opaque-invalid-name,
   --     smtplib.header.opaque-invalid-utf8, smtplib.header.opaque-too-long,
   --     smtplib.header.too-many-headers.
   function Add_Opaque_Field
     (Set : Header_Set; Field : String) return Set_Result;

end Smtplib.Headers.Unsafe;
