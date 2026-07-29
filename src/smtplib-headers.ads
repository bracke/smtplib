--  Smtplib.Headers -- typed RFC 5322 message-level header values (section 18).
--
--  This package stores the *semantic* value of every message-level header field
--  as a typed, immutable value. It never stores serialized bytes: encoded-word
--  generation, header folding, and the "Name: value" wire form are produced by
--  the Phase 11 serializer, never here (invariant HDR-002 -- Headers never
--  fold, and this package exposes no operation that folds).
--
--  What is modeled here (the RFC 5322 message-level fields):
--    Date, From, Sender, Reply-To, To, Cc, Bcc, Subject, Message-ID,
--    In-Reply-To, References, MIME-Version.
--  Each has a dedicated typed representation and a dedicated setter -- there is
--  deliberately no generic "insert a standard field by name" path, so a caller
--  can never smuggle a structured field past its typed validation.
--
--  What is NOT modeled here: the Content-* family (Content-Type,
--  Content-Transfer-Encoding, Content-ID, Content-Disposition,
--  Content-Description, Content-Language). Those are entity-level MIME headers
--  and are owned by the Phase 9 MIME layer, which carries them on the MIME
--  entity they describe -- not on the message-level header set. To keep that
--  ownership clean and avoid duplicating MIME's model, this package treats the
--  Content-* names (and all the standard names above) as *reserved*: a safe
--  custom field whose name matches one of them is rejected, steering the caller
--  to the typed setter (for RFC 5322 fields) or to the MIME layer (for
--  Content-*).
--
--  Safe custom (unstructured) fields carry an arbitrary (name, UTF-8 value)
--  pair the library does not otherwise model. Header names are ASCII only, with
--  no colon, whitespace, or control characters, and compare case-insensitively
--  through an in-library ASCII fold that never depends on the C locale. Header
--  values are UTF-8 semantic text: bare CR, LF, NUL, other control characters,
--  and malformed UTF-8 are all rejected at construction, so a value can never
--  carry a line break (invariant HDR-001). Every stored quantity is bounded
--  (invariant CORE-003), and the configured resource limits -- header count,
--  header-name length, semantic value length -- are enforced when a field is
--  added.
--
--  Multiplicity is enforced by the Header_Set collection (invariant HDR-003):
--  every field modeled here is a singleton (RFC 5322 permits each at most once
--  in a message), so setting one a second time is rejected with a structured
--  error rather than silently replaced; the Phase 10 builder therefore controls
--  any replacement explicitly. Custom and opaque fields are repeatable.
--
--  Errors are values, not exceptions (invariant CORE-001): constructors and
--  set operations return hand-rolled result records carrying either the value
--  or a structured Errors.Error whose dotted message key names the fault.
with Smtplib.Addresses;
with Smtplib.Errors;
with Smtplib.Limits;
with Smtplib.Text;
with Smtplib.Unsafe;

package Smtplib.Headers is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Configured limits
   ---------------------------------------------------------------------------

   --  The three resource limits this package enforces when a field is built or
   --  added. They default to conservative values usable stand-alone, and can be
   --  derived from a full Resource_Limits profile with Limits_From. Each is a
   --  ceiling: the package additionally clamps every value to its own
   --  compile-time storage capacity, so a value is always bounded by
   --  construction whatever the configured limit says.
   type Header_Limits is record
      Max_Name_Length     : Positive := 100;
      Max_Semantic_Length : Positive := 2_000;
      Max_Header_Count    : Positive := 100;
   end record;

   --  The default header limits (the conservative profile's header caps).
   Default_Header_Limits : constant Header_Limits :=
     (Max_Name_Length => 100, Max_Semantic_Length => 2_000,
      Max_Header_Count => 100);

   --  Derive the header limits from a full resource-limits profile.
   --  @param Limits A validated resource-limits profile.
   --  @return The header caps taken from Limits.
   function Limits_From
     (Limits : Smtplib.Limits.Resource_Limits) return Header_Limits;

   ---------------------------------------------------------------------------
   --  Known message-level fields and their canonical spelling
   ---------------------------------------------------------------------------

   --  The RFC 5322 message-level header fields this package models. Each is a
   --  singleton and has a dedicated typed setter; there is no generic setter
   --  for these.
   type Known_Field is
     (Field_Date,
      Field_From,
      Field_Sender,
      Field_Reply_To,
      Field_To,
      Field_Cc,
      Field_Bcc,
      Field_Subject,
      Field_Message_Id,
      Field_In_Reply_To,
      Field_References,
      Field_Mime_Version);

   --  The canonical serialization spelling of a known field (for example
   --  "Message-ID"). Stored so the serializer emits a stable, standard name.
   --  @param Field The known field.
   --  @return Its canonical header name.
   function Canonical_Name (Field : Known_Field) return String;

   --  Whether Name matches a reserved header name -- any known message-level
   --  field or any Content-* MIME field -- under a case-insensitive ASCII fold.
   --  A safe custom field may not use a reserved name.
   --  @param Name The candidate header name.
   --  @return True when Name is reserved.
   function Is_Reserved_Name (Name : String) return Boolean;

   ---------------------------------------------------------------------------
   --  Validated header name (for safe custom fields)
   ---------------------------------------------------------------------------

   --  A validated header field name: ASCII, non-empty, with no colon, no
   --  whitespace, and no control characters, at most Max_Name_Length long.
   type Field_Name is private;

   --  The result of validating a header name.
   type Name_Result is private;

   --  Whether the name was valid.
   function Is_Success (R : Name_Result) return Boolean;

   --  The validated name. Only valid on success.
   function Value (R : Name_Result) return Field_Name with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Name_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Validate a custom header name. A reserved name is rejected so structured
   --  and Content-* fields keep their dedicated typed / MIME representation.
   --  @param Name The candidate name (as the caller spells it).
   --  @param Limits The configured header limits.
   --  @return The validated name, or a failure describing the fault. Message
   --     keys: smtplib.header.empty-name, smtplib.header.invalid-name,
   --     smtplib.header.reserved-name, smtplib.header.name-too-long.
   function Make_Field_Name
     (Name   : String;
      Limits : Header_Limits := Default_Header_Limits) return Name_Result;

   --  The stored (canonical) spelling of a validated name.
   --  @param Item The validated name.
   --  @return The name text.
   function Name_Text (Item : Field_Name) return String;

   ---------------------------------------------------------------------------
   --  Semantic header text (Subject and custom values)
   ---------------------------------------------------------------------------

   --  A validated UTF-8 semantic header value. It never contains a line break:
   --  bare CR, LF, NUL and other control characters are rejected, so the value
   --  carries only unfolded semantic content (invariant HDR-001).
   type Semantic_Text is private;

   --  The result of validating semantic text.
   type Semantic_Result is private;

   --  Whether the text was valid.
   function Is_Success (R : Semantic_Result) return Boolean;

   --  The validated text. Only valid on success.
   function Value (R : Semantic_Result) return Semantic_Text
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Semantic_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Validate a UTF-8 semantic header value. Rejects bare CR, LF, NUL, other
   --  control characters, malformed UTF-8, and over-length input.
   --  @param Text The semantic value (UTF-8).
   --  @param Limits The configured header limits.
   --  @return The validated value, or a failure. Message keys:
   --     smtplib.header.control-character, smtplib.header.invalid-utf8,
   --     smtplib.header.value-too-long.
   function Make_Semantic_Text
     (Text   : String;
      Limits : Header_Limits := Default_Header_Limits) return Semantic_Result;

   --  The stored semantic characters.
   --  @param Item The semantic value.
   --  @return The UTF-8 characters.
   function Text (Item : Semantic_Text) return String;

   ---------------------------------------------------------------------------
   --  Date-time value (the Date field)
   ---------------------------------------------------------------------------

   --  The month of a header date.
   type Month_Name is
     (January, February, March, April, May, June,
      July, August, September, October, November, December);

   subtype Year_Number   is Positive range 1 .. 9_999;
   subtype Day_Number    is Positive range 1 .. 31;
   subtype Hour_Number   is Natural range 0 .. 23;
   subtype Minute_Number is Natural range 0 .. 59;
   --  Second 60 admits a leap second, as RFC 5322 date-time permits.
   subtype Second_Number is Natural range 0 .. 60;
   --  Zone offset from UTC in minutes, within +/- 24 hours.
   subtype Zone_Offset   is Integer range -1_439 .. 1_439;

   --  A typed calendar date-time with an explicit UTC offset. This is a pure
   --  value: the caller supplies the instant (from an injected clock or an
   --  explicit timestamp); this package never reads the wall clock.
   type Header_Date is private;

   --  The result of building a date.
   type Date_Result is private;

   --  Whether the date was valid.
   function Is_Success (R : Date_Result) return Boolean;

   --  The built date. Only valid on success.
   function Value (R : Date_Result) return Header_Date with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Date_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Build a date, validating the day against the month and year (leap years
   --  included) and the offset range.
   --  @param Year The year.
   --  @param Month The month.
   --  @param Day The day of the month.
   --  @param Hour The hour (0 .. 23).
   --  @param Minute The minute (0 .. 59).
   --  @param Second The second (0 .. 60).
   --  @param Zone_Offset_Minutes The UTC offset in minutes.
   --  @return The date, or a failure. Message key smtplib.header.invalid-date.
   function Make_Date
     (Year                : Year_Number;
      Month               : Month_Name;
      Day                 : Day_Number;
      Hour                : Hour_Number;
      Minute              : Minute_Number;
      Second              : Second_Number  := 0;
      Zone_Offset_Minutes : Zone_Offset    := 0) return Date_Result;

   function Year   (Item : Header_Date) return Year_Number;
   function Month  (Item : Header_Date) return Month_Name;
   function Day    (Item : Header_Date) return Day_Number;
   function Hour   (Item : Header_Date) return Hour_Number;
   function Minute (Item : Header_Date) return Minute_Number;
   function Second (Item : Header_Date) return Second_Number;

   --  The UTC offset of the date, in minutes.
   --  @param Item The date.
   --  @return The offset in minutes.
   function Zone_Offset_Minutes (Item : Header_Date) return Zone_Offset;

   ---------------------------------------------------------------------------
   --  Message identifier (Message-ID / In-Reply-To / References)
   ---------------------------------------------------------------------------

   --  A typed message identifier with the RFC 5322 "<id-left@id-right>"
   --  structure. Only the two structural halves are stored; the angle-bracket
   --  wire form is produced by the serializer, never here.
   type Message_Id is private;

   --  The result of building a message identifier.
   type Message_Id_Result is private;

   --  Whether the identifier was valid.
   function Is_Success (R : Message_Id_Result) return Boolean;

   --  The built identifier. Only valid on success.
   function Value (R : Message_Id_Result) return Message_Id
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Message_Id_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Build a message identifier from its two halves. Each half must be
   --  non-empty printable ASCII carrying no whitespace, control characters,
   --  angle brackets, or '@'.
   --  @param Left The id-left (the part before '@').
   --  @param Right The id-right (the part after '@').
   --  @return The identifier, or a failure. Message key
   --     smtplib.header.invalid-message-id.
   function Make_Message_Id (Left, Right : String) return Message_Id_Result;

   --  Parse a bracketed message identifier "<id-left@id-right>".
   --  @param Source The identifier including its angle brackets.
   --  @return The parsed identifier, or a failure. Message key
   --     smtplib.header.invalid-message-id.
   function Parse_Message_Id (Source : String) return Message_Id_Result;

   --  The id-left half.
   --  @param Item The identifier.
   --  @return The part before '@'.
   function Id_Left (Item : Message_Id) return String;

   --  The id-right half.
   --  @param Item The identifier.
   --  @return The part after '@'.
   function Id_Right (Item : Message_Id) return String;

   ---------------------------------------------------------------------------
   --  MIME-Version value
   ---------------------------------------------------------------------------

   --  A typed MIME-Version value ("major.minor"). The near-universal value is
   --  1.0.
   type Mime_Version is private;

   --  The MIME-Version 1.0 value.
   Mime_Version_1_0 : constant Mime_Version;

   --  Build a MIME-Version value.
   --  @param Major The major version.
   --  @param Minor The minor version.
   --  @return The value.
   function Make_Mime_Version (Major, Minor : Natural) return Mime_Version;

   function Major (Item : Mime_Version) return Natural;
   function Minor (Item : Mime_Version) return Natural;

   ---------------------------------------------------------------------------
   --  Address list builders (From / Reply-To / To / Cc / Bcc)
   ---------------------------------------------------------------------------

   --  The most mailboxes a From list may hold.
   Max_From_Mailboxes : constant := 8;

   --  The most addresses (mailboxes and/or groups) an address-list field may
   --  hold.
   Max_List_Addresses : constant := 8;

   --  An ordered, bounded list of header mailboxes (the From field, which is a
   --  list of one or more mailboxes).
   type Mailbox_List is private;

   --  The empty mailbox list.
   Empty_Mailbox_List : constant Mailbox_List;

   --  Append a mailbox. When the list is full the mailbox is dropped and the
   --  list is returned unchanged (it stays bounded).
   --  @param List The list to extend.
   --  @param Item The mailbox to append.
   --  @return The list with Item appended when there is room.
   function Append
     (List : Mailbox_List;
      Item : Smtplib.Addresses.Header_Mailbox) return Mailbox_List;

   --  The number of mailboxes.
   function Count (List : Mailbox_List) return Natural;

   --  The mailbox at a one-based index.
   function Element
     (List : Mailbox_List; Index : Positive)
      return Smtplib.Addresses.Header_Mailbox
     with Pre => Index <= Count (List);

   --  An ordered, bounded list of header addresses (a mailbox or a group), as
   --  carried by Reply-To, To, Cc and Bcc.
   type Address_List is private;

   --  The empty address list.
   Empty_Address_List : constant Address_List;

   --  Append an address, dropping it when the list is full.
   --  @param List The list to extend.
   --  @param Item The header address to append.
   --  @return The list with Item appended when there is room.
   function Append
     (List : Address_List;
      Item : Smtplib.Addresses.Header_Address) return Address_List;

   --  The number of addresses.
   function Count (List : Address_List) return Natural;

   --  The address at a one-based index.
   function Element
     (List : Address_List; Index : Positive)
      return Smtplib.Addresses.Header_Address
     with Pre => Index <= Count (List);

   --  The most identifiers an In-Reply-To or References list may hold.
   Max_Message_Ids : constant := 32;

   --  An ordered, bounded list of message identifiers (In-Reply-To,
   --  References).
   type Message_Id_List is private;

   --  The empty identifier list.
   Empty_Message_Id_List : constant Message_Id_List;

   --  Append an identifier, dropping it when the list is full.
   --  @param List The list to extend.
   --  @param Item The identifier to append.
   --  @return The list with Item appended when there is room.
   function Append (List : Message_Id_List; Item : Message_Id) return Message_Id_List;

   --  The number of identifiers.
   function Count (List : Message_Id_List) return Natural;

   --  The identifier at a one-based index.
   function Element (List : Message_Id_List; Index : Positive) return Message_Id
     with Pre => Index <= Count (List);

   ---------------------------------------------------------------------------
   --  The header set
   ---------------------------------------------------------------------------

   --  The most safe custom fields a header set may hold.
   Max_Custom_Fields : constant := 16;

   --  The most opaque (unsafe) fields a header set may hold.
   Max_Opaque_Fields : constant := 8;

   --  An immutable, bounded collection of a message's semantic header values.
   --  It holds at most one of each modeled singleton field (enforcing invariant
   --  HDR-003), any number of safe custom fields, and any opaque fields added
   --  through the Unsafe child; it also records whether any opaque field has
   --  made the message transformation-restricted. It is built once and read;
   --  every "Set_*" / "Add_*" operation returns a new set.
   type Header_Set is private;

   --  The result of a set operation: the extended set, or a structured error.
   type Set_Result is private;

   --  Whether the operation succeeded.
   function Is_Success (R : Set_Result) return Boolean;

   --  The extended set. Only valid on success.
   function Value (R : Set_Result) return Header_Set with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Set_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  An empty header set carrying the given limits. The limits are remembered
   --  and applied by later Add_* operations that take semantic text or names.
   --  @param Limits The configured header limits.
   --  @return A new, empty header set.
   function Empty_Set
     (Limits : Header_Limits := Default_Header_Limits) return Header_Set;

   --  The limits configured for the set.
   function Limits (Set : Header_Set) return Header_Limits;

   --  The number of header fields present (every singleton set, plus each
   --  custom and opaque field). Used to enforce Max_Header_Count.
   function Field_Count (Set : Header_Set) return Natural;

   --  Set the Date field. Rejected when a Date is already present
   --  (smtplib.header.duplicate-singleton) or the header-count limit is reached
   --  (smtplib.header.too-many-headers).
   function Set_Date (Set : Header_Set; Value : Header_Date) return Set_Result;

   --  Set the From field. From is a list of one or more mailboxes; an empty
   --  list is rejected (smtplib.header.empty-from). Singleton and count rules
   --  as for Set_Date.
   function Set_From (Set : Header_Set; Value : Mailbox_List) return Set_Result;

   --  Set the Sender field (a single mailbox). Singleton and count rules apply.
   function Set_Sender
     (Set : Header_Set; Value : Smtplib.Addresses.Header_Mailbox) return Set_Result;

   --  Set the Reply-To field (an address list). Singleton and count rules apply.
   function Set_Reply_To (Set : Header_Set; Value : Address_List) return Set_Result;

   --  Set the To field (an address list). Singleton and count rules apply.
   function Set_To (Set : Header_Set; Value : Address_List) return Set_Result;

   --  Set the Cc field (an address list). Singleton and count rules apply.
   function Set_Cc (Set : Header_Set; Value : Address_List) return Set_Result;

   --  Set the Bcc field (an address list). Singleton and count rules apply.
   function Set_Bcc (Set : Header_Set; Value : Address_List) return Set_Result;

   --  Set the Subject field (semantic text). Singleton and count rules apply.
   function Set_Subject (Set : Header_Set; Value : Semantic_Text) return Set_Result;

   --  Set the Message-ID field. Singleton and count rules apply.
   function Set_Message_Id (Set : Header_Set; Value : Message_Id) return Set_Result;

   --  Set the In-Reply-To field (an identifier list). Singleton/count rules.
   function Set_In_Reply_To
     (Set : Header_Set; Value : Message_Id_List) return Set_Result;

   --  Set the References field (an identifier list). Singleton/count rules.
   function Set_References
     (Set : Header_Set; Value : Message_Id_List) return Set_Result;

   --  Set the MIME-Version field. Singleton and count rules apply.
   function Set_Mime_Version
     (Set : Header_Set; Value : Mime_Version) return Set_Result;

   --  Add a safe custom (unstructured) field. The name is validated by
   --  Make_Field_Name (ASCII, no colon/whitespace/controls, not reserved) and
   --  the value by Make_Semantic_Text (UTF-8, no line break or controls). Any
   --  number of custom fields may be added, up to Max_Custom_Fields and the
   --  configured header-count limit.
   --  @param Set The set to extend.
   --  @param Name The field name.
   --  @param Value The field's semantic value (UTF-8).
   --  @return The extended set, or a failure describing the fault.
   function Add_Custom_Field
     (Set : Header_Set; Name : String; Value : String) return Set_Result;

   ---------------------------------------------------------------------------
   --  Reading a header set back
   ---------------------------------------------------------------------------

   function Has_Date (Set : Header_Set) return Boolean;
   function Date (Set : Header_Set) return Header_Date with Pre => Has_Date (Set);

   function Has_From (Set : Header_Set) return Boolean;
   function From (Set : Header_Set) return Mailbox_List with Pre => Has_From (Set);

   function Has_Sender (Set : Header_Set) return Boolean;
   function Sender (Set : Header_Set) return Smtplib.Addresses.Header_Mailbox
     with Pre => Has_Sender (Set);

   function Has_Reply_To (Set : Header_Set) return Boolean;
   function Reply_To (Set : Header_Set) return Address_List
     with Pre => Has_Reply_To (Set);

   function Has_To (Set : Header_Set) return Boolean;
   function To (Set : Header_Set) return Address_List with Pre => Has_To (Set);

   function Has_Cc (Set : Header_Set) return Boolean;
   function Cc (Set : Header_Set) return Address_List with Pre => Has_Cc (Set);

   function Has_Bcc (Set : Header_Set) return Boolean;
   function Bcc (Set : Header_Set) return Address_List with Pre => Has_Bcc (Set);

   function Has_Subject (Set : Header_Set) return Boolean;
   function Subject (Set : Header_Set) return Semantic_Text
     with Pre => Has_Subject (Set);

   function Has_Message_Id (Set : Header_Set) return Boolean;
   function Message_Id_Of (Set : Header_Set) return Message_Id
     with Pre => Has_Message_Id (Set);

   function Has_In_Reply_To (Set : Header_Set) return Boolean;
   function In_Reply_To (Set : Header_Set) return Message_Id_List
     with Pre => Has_In_Reply_To (Set);

   function Has_References (Set : Header_Set) return Boolean;
   function References (Set : Header_Set) return Message_Id_List
     with Pre => Has_References (Set);

   function Has_Mime_Version (Set : Header_Set) return Boolean;
   function Mime_Version_Of (Set : Header_Set) return Mime_Version
     with Pre => Has_Mime_Version (Set);

   --  The number of safe custom fields.
   function Custom_Field_Count (Set : Header_Set) return Natural;

   --  The name of the custom field at a one-based index.
   function Custom_Field_Name (Set : Header_Set; Index : Positive) return String
     with Pre => Index <= Custom_Field_Count (Set);

   --  The value of the custom field at a one-based index.
   function Custom_Field_Value (Set : Header_Set; Index : Positive) return String
     with Pre => Index <= Custom_Field_Count (Set);

   --  The number of opaque (unsafe) fields.
   function Opaque_Field_Count (Set : Header_Set) return Natural;

   --  The raw content of the opaque field at a one-based index.
   function Opaque_Field (Set : Header_Set; Index : Positive) return String
     with Pre => Index <= Opaque_Field_Count (Set);

   --  Whether the set has been made transformation-restricted -- true once any
   --  opaque field has been added through the Unsafe child. Other phases read
   --  this flag and refrain from transformations they cannot prove safe.
   function Is_Transformation_Restricted (Set : Header_Set) return Boolean;

   --  The set of deliberately unsafe choices in effect for this header set. It
   --  carries Opaque_Prevalidated_Header_Field once any opaque field is added.
   function Unsafe_Choices
     (Set : Header_Set) return Smtplib.Unsafe.Unsafe_Choice_Set;

private

   ---------------------------------------------------------------------------
   --  Compile-time storage ceilings
   ---------------------------------------------------------------------------

   Max_Name_Storage     : constant := 200;
   Max_Semantic_Storage : constant := 2_000;
   Max_Id_Left_Storage  : constant := 200;
   Max_Id_Right_Storage : constant := 255;
   Max_Opaque_Storage   : constant := 2_048;

   package Name_Store     is new Smtplib.Text.Bounded (Max_Name_Storage);
   package Semantic_Store is new Smtplib.Text.Bounded (Max_Semantic_Storage);
   package Id_Left_Store  is new Smtplib.Text.Bounded (Max_Id_Left_Storage);
   package Id_Right_Store is new Smtplib.Text.Bounded (Max_Id_Right_Storage);
   package Opaque_Store   is new Smtplib.Text.Bounded (Max_Opaque_Storage);

   ---------------------------------------------------------------------------
   --  Field name and semantic text
   ---------------------------------------------------------------------------

   type Field_Name is record
      Text : Name_Store.Bounded_String := Name_Store.Empty;
   end record;

   type Name_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Field_Name;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   type Semantic_Text is record
      Content : Semantic_Store.Bounded_String := Semantic_Store.Empty;
   end record;

   type Semantic_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Semantic_Text;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   ---------------------------------------------------------------------------
   --  Date
   ---------------------------------------------------------------------------

   type Header_Date is record
      Year                : Year_Number   := 1;
      Month               : Month_Name    := January;
      Day                 : Day_Number    := 1;
      Hour                : Hour_Number    := 0;
      Minute              : Minute_Number  := 0;
      Second              : Second_Number  := 0;
      Zone_Offset_Minutes : Zone_Offset    := 0;
   end record;

   type Date_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Header_Date;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   ---------------------------------------------------------------------------
   --  Message identifier
   ---------------------------------------------------------------------------

   type Message_Id is record
      Left  : Id_Left_Store.Bounded_String  := Id_Left_Store.Empty;
      Right : Id_Right_Store.Bounded_String := Id_Right_Store.Empty;
   end record;

   type Message_Id_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Message_Id;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   ---------------------------------------------------------------------------
   --  MIME-Version
   ---------------------------------------------------------------------------

   type Mime_Version is record
      Major : Natural := 1;
      Minor : Natural := 0;
   end record;

   Mime_Version_1_0 : constant Mime_Version := (Major => 1, Minor => 0);

   ---------------------------------------------------------------------------
   --  Lists
   ---------------------------------------------------------------------------

   type Mailbox_Array is
     array (1 .. Max_From_Mailboxes) of Smtplib.Addresses.Header_Mailbox;

   type Mailbox_List is record
      Count : Natural       := 0;
      Items : Mailbox_Array := [others => <>];
   end record;

   Empty_Mailbox_List : constant Mailbox_List :=
     (Count => 0, Items => [others => <>]);

   type Address_Array is
     array (1 .. Max_List_Addresses) of Smtplib.Addresses.Header_Address;

   type Address_List is record
      Count : Natural       := 0;
      Items : Address_Array := [others => <>];
   end record;

   Empty_Address_List : constant Address_List :=
     (Count => 0, Items => [others => <>]);

   type Message_Id_Array is array (1 .. Max_Message_Ids) of Message_Id;

   type Message_Id_List is record
      Count : Natural          := 0;
      Items : Message_Id_Array := [others => <>];
   end record;

   Empty_Message_Id_List : constant Message_Id_List :=
     (Count => 0, Items => [others => <>]);

   ---------------------------------------------------------------------------
   --  Custom and opaque fields
   ---------------------------------------------------------------------------

   type Custom_Field is record
      Name  : Name_Store.Bounded_String     := Name_Store.Empty;
      Value : Semantic_Store.Bounded_String := Semantic_Store.Empty;
   end record;

   type Custom_Array is array (1 .. Max_Custom_Fields) of Custom_Field;

   type Opaque_Field_Record is record
      Content : Opaque_Store.Bounded_String := Opaque_Store.Empty;
   end record;

   type Opaque_Array is array (1 .. Max_Opaque_Fields) of Opaque_Field_Record;

   ---------------------------------------------------------------------------
   --  The header set
   ---------------------------------------------------------------------------

   type Header_Set is record
      Config             : Header_Limits := Default_Header_Limits;

      Has_Date           : Boolean := False;
      Date_Value         : Header_Date;

      Has_From           : Boolean := False;
      From_Value         : Mailbox_List;

      Has_Sender         : Boolean := False;
      Sender_Value       : Smtplib.Addresses.Header_Mailbox;

      Has_Reply_To       : Boolean := False;
      Reply_To_Value     : Address_List;

      Has_To             : Boolean := False;
      To_Value           : Address_List;

      Has_Cc             : Boolean := False;
      Cc_Value           : Address_List;

      Has_Bcc            : Boolean := False;
      Bcc_Value          : Address_List;

      Has_Subject        : Boolean := False;
      Subject_Value      : Semantic_Text;

      Has_Message_Id     : Boolean := False;
      Message_Id_Value   : Message_Id;

      Has_In_Reply_To    : Boolean := False;
      In_Reply_To_Value  : Message_Id_List;

      Has_References     : Boolean := False;
      References_Value   : Message_Id_List;

      Has_Mime_Version   : Boolean := False;
      Mime_Version_Value : Mime_Version;

      Custom_Count       : Natural := 0;
      Customs            : Custom_Array := [others => <>];

      Opaque_Count       : Natural := 0;
      Opaques            : Opaque_Array := [others => <>];

      Restricted         : Boolean := False;
      Choices            : Smtplib.Unsafe.Unsafe_Choice_Set :=
                             Smtplib.Unsafe.No_Unsafe_Choices;
   end record;

   type Set_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Header_Set;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

end Smtplib.Headers;
