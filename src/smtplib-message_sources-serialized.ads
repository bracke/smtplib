--  Smtplib.Message_Sources.Serialized -- complete serialized-message sources
--  (sections 1 and 20).
--
--  A serialized message is a complete, on-the-wire RFC 5322 message the SMTP
--  engine can send directly, bypassing the message builder (section 1: the
--  transport accepts an already-serialized source). It is a LIGHTWEIGHT handle
--  over a Content_Source plus declared transport metadata -- it stores a
--  reference to the content and a few scalars, never the message bytes, so it
--  stays small.
--
--  It declares, for the engine to act on: the header charset (ASCII, or UTF-8
--  which needs SMTPUTF8), the body transport requirement (7bit / 8bit / binary),
--  the line-ending state (CRLF-canonical, or needs canonicalization), structural
--  validity, size, and repeatability. Size and repeatability come from the
--  backing content source's capabilities.
--
--  Validation modes trade rigor for cost, and NONE of them is a general hostile-
--  input MIME parser (section 3 non-goal):
--    Full         -- validate the header block, its blank-line separator, and
--                    classify line endings over the whole message.
--    Header_Block -- validate only the header block and the blank-line separator.
--    Line_Endings -- classify the CRLF state only; do not require headers.
--    Trust_Unsafe -- the caller asserts validity; nothing is read, and the
--                    Unsafe.Trusted_Raw_Message choice is recorded so the trust
--                    is traceable. Trust remains subject to transport framing and
--                    resource limits downstream.
--
--  Reading validation (any mode but Trust_Unsafe) consumes the content once, so
--  a serialized message that must also be sent should be backed by a Reopenable
--  or Random_Access source.
with Smtplib.Unsafe;

package Smtplib.Message_Sources.Serialized is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Declared transport metadata
   ---------------------------------------------------------------------------

   --  Whether the header block is pure ASCII or contains UTF-8 (needs SMTPUTF8).
   type Header_Charset is (Ascii_Headers, Utf8_Headers);

   --  The transport requirement the body imposes on the SMTP path.
   type Body_Transport is (Seven_Bit, Eight_Bit, Binary);

   --  Whether the message is already CRLF-canonical or needs canonicalization.
   type Line_Ending_State is (Crlf_Canonical, Needs_Canonicalization);

   --  How much of the serialized message to validate.
   type Validation_Mode is (Full, Header_Block, Line_Endings, Trust_Unsafe);

   --  Whether validation accepted or rejected the message.
   type Validation_Outcome is (Accepted, Rejected);

   ---------------------------------------------------------------------------
   --  The serialized-message handle
   ---------------------------------------------------------------------------

   --  A lightweight handle over a Content_Source plus declared metadata. The
   --  backing content is an access discriminant, so the handle references it
   --  (never copies the bytes) and shares its owner's lifetime.
   type Serialized_Message
     (Content : not null access Content_Source'Class) is limited private;

   --  Validate the message under Mode, filling the handle's declared metadata.
   --  Charset and Transport are declared by the caller (it knows the message);
   --  the line-ending state and structural validity are derived by the scanning
   --  modes and taken as declared under Trust_Unsafe. On any scanning mode the
   --  content is opened, read once, and closed.
   --  @param Msg The handle to validate (its Content discriminant is the source).
   --  @param Mode The validation mode.
   --  @param Context The ambient limits (bounds the validation read).
   --  @param Charset The declared header charset.
   --  @param Transport The declared body transport requirement.
   --  @param Line_State The declared line-ending state (used under Trust_Unsafe).
   --  @param Result Whether the message was accepted.
   procedure Build
     (Msg        : in out Serialized_Message;
      Mode       : Validation_Mode;
      Context    : Operation_Context;
      Charset    : Header_Charset    := Ascii_Headers;
      Transport  : Body_Transport    := Seven_Bit;
      Line_State : Line_Ending_State := Crlf_Canonical;
      Result     : out Validation_Outcome);

   --  The validation mode the handle was built with.
   function Mode_Of (Msg : Serialized_Message) return Validation_Mode;

   --  The declared header charset.
   function Charset_Of (Msg : Serialized_Message) return Header_Charset;

   --  Whether the header charset requires the SMTPUTF8 extension.
   function Requires_Smtputf8 (Msg : Serialized_Message) return Boolean;

   --  The declared body transport requirement.
   function Transport_Of (Msg : Serialized_Message) return Body_Transport;

   --  The line-ending state (derived by scanning modes).
   function Line_Endings_Of (Msg : Serialized_Message) return Line_Ending_State;

   --  Whether the message was accepted as structurally valid.
   function Is_Valid (Msg : Serialized_Message) return Boolean;

   --  The message size, from the backing content's capabilities.
   function Size_Of (Msg : Serialized_Message) return Size_Estimate;

   --  The message repeatability, from the backing content's capabilities.
   function Repeatability_Of
     (Msg : Serialized_Message) return Source_Repeatability;

   --  The unsafe choices the handle records (Trusted_Raw_Message under
   --  Trust_Unsafe), so any trust is traceable end to end.
   function Unsafe_Choices
     (Msg : Serialized_Message) return Smtplib.Unsafe.Unsafe_Choice_Set;

   --  The backing content source, so the SMTP engine can open and stream it.
   --  @param Msg The handle to inspect.
   --  @return The backing content source (the Content discriminant).
   function Source (Msg : Serialized_Message) return access Content_Source'Class;

   ---------------------------------------------------------------------------
   --  Nested serialized source (a serialized message used as content)
   ---------------------------------------------------------------------------

   --  A content source that yields a serialized message's octets, for embedding
   --  one message inside another (e.g. message/rfc822). It delegates every
   --  operation to the serialized message's backing content.
   type Nested_Source
     (Message : not null access Serialized_Message) is
     limited new Content_Source with private;

   overriding function Capabilities
     (Src : Nested_Source) return Source_Capabilities;
   overriding procedure Open
     (Src     : in out Nested_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome);
   overriding procedure Read
     (Src    : in out Nested_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome);
   overriding procedure Close (Src : in out Nested_Source);
   overriding function Last_Error
     (Src : Nested_Source) return Smtplib.Errors.Error;

private

   type Serialized_Message
     (Content : not null access Content_Source'Class) is limited record
      Mode       : Validation_Mode                  := Trust_Unsafe;
      Charset    : Header_Charset                   := Ascii_Headers;
      Transport  : Body_Transport                   := Seven_Bit;
      Line_State : Line_Ending_State                := Crlf_Canonical;
      Valid      : Boolean                          := False;
      Byte_Size  : Size_Estimate                    := Unknown_Size;
      Repeat     : Source_Repeatability             := Single_Use;
      Unsafe     : Smtplib.Unsafe.Unsafe_Choice_Set :=
        Smtplib.Unsafe.No_Unsafe_Choices;
   end record;

   type Nested_Source
     (Message : not null access Serialized_Message) is
     limited new Content_Source with null record;

end Smtplib.Message_Sources.Serialized;
