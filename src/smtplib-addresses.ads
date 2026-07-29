--  Smtplib.Addresses -- typed, immutable e-mail address values (section 10).
--
--  SMTP envelope addresses and RFC 5322 header addresses are kept strictly
--  separate here. Envelope addresses (Envelope_Mailbox, Reverse_Path,
--  Forward_Path) are what MAIL FROM and RCPT TO carry; header addresses
--  (Header_Mailbox, Header_Address, Address_Group) are what From/To/Cc carry and
--  may add display names and groups that have no envelope meaning. A group is a
--  header construct and is never a valid SMTP path -- there is deliberately no
--  conversion from a group to any envelope path type.
--
--  Every value is bounded and immutable. Local parts preserve their exact
--  semantic content and are never silently case-folded (invariant ADDR-001);
--  serialization re-quotes only when required. Domains validate ASCII DNS label
--  syntax and compare case-insensitively using an ASCII, locale-independent fold
--  (invariant ADDR-002); the ASCII transport form is distinguished from the
--  Unicode display form, and IDN conversion is left to an explicit adapter.
--
--  Parsers default to strict mode, offer a compatible mode, never silently
--  repair, and report failures as structured results carrying an Errors.Error
--  (a dotted key naming the fault kind, plus an "offset" argument giving the
--  one-based octet position). Bare CR, LF, NUL, control characters, malformed
--  UTF-8, multiple unquoted '@', and configured size violations are rejected.
with Smtplib.Errors;
with Smtplib.Text;

package Smtplib.Addresses is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Parsing options and fault positions
   ---------------------------------------------------------------------------

   --  Whether a parser rejects everything the grammar disallows (Strict) or
   --  tolerates a defined set of lenient constructs (Compatible). Neither mode
   --  ever silently repairs input.
   type Parse_Mode is (Strict, Compatible);

   --  Options controlling a parse. Max_Local_Octets and Max_Domain_Octets carry
   --  the RFC 5321 structural limits by default and can be tightened to mirror a
   --  configured Resource_Limits profile.
   type Parse_Options is record
      Mode              : Parse_Mode := Strict;
      Allow_Unicode     : Boolean := False;
      Max_Local_Octets  : Positive := 64;
      Max_Domain_Octets : Positive := 255;
   end record;

   --  The default parse options: strict, ASCII-only, RFC 5321 size limits.
   Default_Options : constant Parse_Options :=
     (Mode              => Strict,
      Allow_Unicode     => False,
      Max_Local_Octets  => 64,
      Max_Domain_Octets => 255);

   --  The one-based octet offset a parse failure points at, read back from a
   --  failure error. Returns zero when the error carries no offset.
   --  @param E A structured error produced by a parser in this package.
   --  @return The recorded octet offset, or zero.
   function Error_Offset (E : Smtplib.Errors.Error) return Natural;

   ---------------------------------------------------------------------------
   --  Local part
   ---------------------------------------------------------------------------

   --  The part of a mailbox to the left of '@'. Stores exact semantic content
   --  (with quoting and escapes removed) and never case-folds.
   type Local_Part is private;

   --  The result of parsing a local part: the value on success, else a
   --  structured error whose message key names the fault and whose "offset"
   --  argument gives the octet position.
   type Local_Part_Result is private;

   --  Whether the parse succeeded.
   function Is_Success (R : Local_Part_Result) return Boolean;

   --  The parsed value. Only valid on success.
   function Value (R : Local_Part_Result) return Local_Part
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Local_Part_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Parse a local part from dot-atom or quoted-string source syntax.
   --  @param Source The source local part (as written, with any quoting).
   --  @param Options The parse options.
   --  @return The parsed value, or a failure describing the fault.
   function Parse_Local_Part
     (Source  : String;
      Options : Parse_Options := Default_Options) return Local_Part_Result;

   --  The exact semantic content (unquoted, unescaped). May be UTF-8.
   --  @param Item The local part.
   --  @return The semantic characters.
   function Semantic (Item : Local_Part) return String;

   --  Whether serialization must quote this local part.
   --  @param Item The local part.
   --  @return True when the semantic content is not a bare dot-atom.
   function Requires_Quoting (Item : Local_Part) return Boolean;

   --  Whether the semantic content is pure ASCII.
   --  @param Item The local part.
   --  @return True when no octet is >= 128.
   function Is_Ascii (Item : Local_Part) return Boolean;

   --  The wire form: a bare dot-atom, or a quoted string when required.
   --  @param Item The local part.
   --  @return The serialized local part.
   function Serialize (Item : Local_Part) return String;

   --  How a local part's case is treated in a comparison. There is no default:
   --  a caller must state the policy so the local part is never silently folded.
   type Local_Case_Policy is (Case_Sensitive, Ascii_Case_Insensitive);

   --  Compare two local parts under an explicit case policy.
   --  @param Left The first local part.
   --  @param Right The second local part.
   --  @param Policy Whether ASCII case is significant.
   --  @return True when the local parts are equal under Policy.
   function Local_Parts_Equal
     (Left, Right : Local_Part;
      Policy      : Local_Case_Policy) return Boolean;

   ---------------------------------------------------------------------------
   --  DNS domain
   ---------------------------------------------------------------------------

   --  A DNS domain: one or more validated labels. When Unicode is allowed a
   --  label may be a U-label, in which case the ASCII transport form requires an
   --  explicit IDN adapter.
   type Domain is private;

   --  The result of parsing a domain.
   type Domain_Result is private;

   --  Whether the parse succeeded.
   function Is_Success (R : Domain_Result) return Boolean;

   --  The parsed domain. Only valid on success.
   function Value (R : Domain_Result) return Domain with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Domain_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Parse and validate a DNS domain.
   --  @param Source The dotted domain text.
   --  @param Options The parse options.
   --  @return The parsed domain, or a failure describing the fault.
   function Parse_Domain
     (Source  : String;
      Options : Parse_Options := Default_Options) return Domain_Result;

   --  Whether every label is pure ASCII (no IDN conversion needed).
   --  @param Item The domain.
   --  @return True when the domain is all ASCII.
   function Is_All_Ascii (Item : Domain) return Boolean;

   --  Whether the domain needs SMTPUTF8 (it contains a U-label).
   --  @param Item The domain.
   --  @return True when a label is non-ASCII.
   function Requires_Smtputf8 (Item : Domain) return Boolean;

   --  The number of labels.
   --  @param Item The domain.
   --  @return The label count.
   function Label_Count (Item : Domain) return Positive;

   --  The label at a one-based index.
   --  @param Item The domain.
   --  @param Index The one-based label position.
   --  @return The label text.
   function Label (Item : Domain; Index : Positive) return String
     with Pre => Index <= Label_Count (Item);

   --  The Unicode display form (the labels as parsed).
   --  @param Item The domain.
   --  @return The display form.
   function Display_Form (Item : Domain) return String;

   --  The canonical ASCII transport form. Only valid for all-ASCII domains;
   --  a domain with a U-label must be converted through an IDN adapter first.
   --  @param Item The domain.
   --  @return The ASCII transport form.
   function To_Ascii (Item : Domain) return String
     with Pre => Is_All_Ascii (Item);

   --  Compare two domains. DNS comparison is always case-insensitive over ASCII
   --  labels using a locale-independent fold; non-ASCII octets compare exactly.
   --  @param Left The first domain.
   --  @param Right The second domain.
   --  @return True when the domains are equal.
   function Domains_Equal (Left, Right : Domain) return Boolean;

   ---------------------------------------------------------------------------
   --  Address literal
   ---------------------------------------------------------------------------

   --  Which literal grammar a bracketed address literal follows.
   type Literal_Kind is (Ipv4_Literal, Ipv6_Literal, General_Literal);

   --  A bracketed address literal: "[1.2.3.4]", "[IPv6:...]", or a validated
   --  "[tag:content]" general literal.
   type Address_Literal is private;

   --  The result of parsing an address literal.
   type Address_Literal_Result is private;

   --  Whether the parse succeeded.
   function Is_Success (R : Address_Literal_Result) return Boolean;

   --  The parsed literal. Only valid on success.
   function Value (R : Address_Literal_Result) return Address_Literal
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Address_Literal_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Parse a bracketed address literal.
   --  @param Source The literal including its surrounding brackets.
   --  @param Options The parse options.
   --  @return The parsed literal, or a failure describing the fault.
   function Parse_Address_Literal
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Address_Literal_Result;

   --  Which literal grammar the value follows.
   --  @param Item The address literal.
   --  @return The literal kind.
   function Kind (Item : Address_Literal) return Literal_Kind;

   --  The wire form, including the surrounding brackets.
   --  @param Item The address literal.
   --  @return The serialized literal.
   function Serialize (Item : Address_Literal) return String;

   ---------------------------------------------------------------------------
   --  Mailbox domain (a domain or an address literal)
   ---------------------------------------------------------------------------

   --  The right-hand side of a mailbox: either a DNS domain or an address
   --  literal.
   type Mailbox_Domain is private;

   --  The result of parsing a mailbox domain.
   type Mailbox_Domain_Result is private;

   --  Whether the parse succeeded.
   function Is_Success (R : Mailbox_Domain_Result) return Boolean;

   --  The parsed mailbox domain. Only valid on success.
   function Value (R : Mailbox_Domain_Result) return Mailbox_Domain
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Mailbox_Domain_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Wrap a DNS domain as a mailbox domain.
   --  @param Item The domain.
   --  @return The mailbox domain.
   function From_Domain (Item : Domain) return Mailbox_Domain;

   --  Wrap an address literal as a mailbox domain.
   --  @param Item The address literal.
   --  @return The mailbox domain.
   function From_Literal (Item : Address_Literal) return Mailbox_Domain;

   --  Parse either a domain or a bracketed literal.
   --  @param Source The domain or literal text.
   --  @param Options The parse options.
   --  @return The parsed mailbox domain, or a failure.
   function Parse_Mailbox_Domain
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Mailbox_Domain_Result;

   --  Whether the mailbox domain is an address literal.
   --  @param Item The mailbox domain.
   --  @return True for a literal, False for a DNS domain.
   function Is_Literal (Item : Mailbox_Domain) return Boolean;

   --  The DNS domain. Only valid when the value is not a literal.
   --  @param Item The mailbox domain.
   --  @return The wrapped domain.
   function As_Domain (Item : Mailbox_Domain) return Domain
     with Pre => not Is_Literal (Item);

   --  The address literal. Only valid when the value is a literal.
   --  @param Item The mailbox domain.
   --  @return The wrapped literal.
   function As_Literal (Item : Mailbox_Domain) return Address_Literal
     with Pre => Is_Literal (Item);

   --  Whether the mailbox domain needs SMTPUTF8 (a domain U-label; never a
   --  literal).
   --  @param Item The mailbox domain.
   --  @return True when SMTPUTF8 is required by the domain.
   function Requires_Smtputf8 (Item : Mailbox_Domain) return Boolean;

   --  The wire form (a domain or a bracketed literal).
   --  @param Item The mailbox domain.
   --  @return The serialized mailbox domain.
   function Serialize (Item : Mailbox_Domain) return String;

   ---------------------------------------------------------------------------
   --  Envelope mailbox
   ---------------------------------------------------------------------------

   --  An SMTP envelope mailbox: a local part plus a mailbox domain. This is the
   --  address form MAIL FROM and RCPT TO carry; it serializes without angle
   --  brackets and reports whether SMTPUTF8 is required.
   type Envelope_Mailbox is private;

   --  The result of parsing an envelope mailbox.
   type Envelope_Mailbox_Result is private;

   --  Whether the parse succeeded.
   function Is_Success (R : Envelope_Mailbox_Result) return Boolean;

   --  The parsed mailbox. Only valid on success.
   function Value (R : Envelope_Mailbox_Result) return Envelope_Mailbox
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Envelope_Mailbox_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Build an envelope mailbox from its parts.
   --  @param Local The local part.
   --  @param Domain The mailbox domain.
   --  @return The envelope mailbox.
   function Make_Envelope_Mailbox
     (Local  : Local_Part;
      Domain : Mailbox_Domain) return Envelope_Mailbox;

   --  Parse "local@domain" (no angle brackets). Exactly one unquoted '@' must
   --  separate the local part from the domain.
   --  @param Source The addr-spec text.
   --  @param Options The parse options.
   --  @return The parsed mailbox, or a failure describing the fault.
   function Parse_Envelope_Mailbox
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Envelope_Mailbox_Result;

   --  The local part.
   --  @param Item The envelope mailbox.
   --  @return The local part.
   function Local_Of (Item : Envelope_Mailbox) return Local_Part;

   --  The mailbox domain.
   --  @param Item The envelope mailbox.
   --  @return The mailbox domain.
   function Domain_Of (Item : Envelope_Mailbox) return Mailbox_Domain;

   --  Whether SMTPUTF8 is required: a non-ASCII local part or a domain U-label.
   --  @param Item The envelope mailbox.
   --  @return True when SMTPUTF8 is required.
   function Requires_Smtputf8 (Item : Envelope_Mailbox) return Boolean;

   --  The wire form "local@domain", without angle brackets.
   --  @param Item The envelope mailbox.
   --  @return The serialized mailbox.
   function Serialize (Item : Envelope_Mailbox) return String;

   --  Compare two envelope mailboxes: the local part under Local_Policy and the
   --  domain always case-insensitively.
   --  @param Left The first mailbox.
   --  @param Right The second mailbox.
   --  @param Local_Policy The local-part case policy.
   --  @return True when the mailboxes are equal.
   function Mailboxes_Equal
     (Left, Right  : Envelope_Mailbox;
      Local_Policy : Local_Case_Policy) return Boolean;

   ---------------------------------------------------------------------------
   --  Reverse path and forward path (envelope paths)
   ---------------------------------------------------------------------------

   --  An SMTP reverse path (the MAIL FROM argument). It is either the null
   --  reverse path "<>" -- a real, distinct value, not an empty mailbox -- or an
   --  envelope mailbox.
   type Reverse_Path is private;

   --  The null reverse path "<>": a bounce/notification sender. This is a
   --  distinct typed value, never an empty forward path.
   Null_Reverse_Path : constant Reverse_Path;

   --  Build a non-null reverse path from a mailbox.
   --  @param Item The envelope mailbox.
   --  @return The reverse path carrying Item.
   function Reverse_Path_Of (Item : Envelope_Mailbox) return Reverse_Path;

   --  Parse a reverse path: "<>" yields the null reverse path, "<local@domain>"
   --  a mailbox path.
   --  @param Source The reverse-path text (with angle brackets).
   --  @param Options The parse options.
   --  @return The parsed reverse path, or a failure.
   --  The result of parsing a reverse path.
   type Reverse_Path_Result is private;

   --  Whether the parse succeeded.
   function Is_Success (R : Reverse_Path_Result) return Boolean;

   --  The parsed reverse path. Only valid on success.
   function Value (R : Reverse_Path_Result) return Reverse_Path
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Reverse_Path_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   function Parse_Reverse_Path
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Reverse_Path_Result;

   --  Whether this is the null reverse path "<>".
   --  @param Item The reverse path.
   --  @return True for the null reverse path.
   function Is_Null (Item : Reverse_Path) return Boolean;

   --  The mailbox of a non-null reverse path.
   --  @param Item The reverse path.
   --  @return The envelope mailbox.
   function Mailbox (Item : Reverse_Path) return Envelope_Mailbox
     with Pre => not Is_Null (Item);

   --  The wire form: "<>" for the null path, else "<local@domain>".
   --  @param Item The reverse path.
   --  @return The serialized reverse path.
   function Serialize (Item : Reverse_Path) return String;

   --  An SMTP forward path (a RCPT TO argument). A forward path always carries a
   --  mailbox and can never be null.
   type Forward_Path is private;

   --  The result of parsing a forward path.
   type Forward_Path_Result is private;

   --  Whether the parse succeeded.
   function Is_Success (R : Forward_Path_Result) return Boolean;

   --  The parsed forward path. Only valid on success.
   function Value (R : Forward_Path_Result) return Forward_Path
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Forward_Path_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Build a forward path from a mailbox.
   --  @param Item The envelope mailbox.
   --  @return The forward path carrying Item.
   function Forward_Path_Of (Item : Envelope_Mailbox) return Forward_Path;

   --  Parse a forward path "<local@domain>". The null path is rejected: a
   --  forward path is never null.
   --  @param Source The forward-path text (with angle brackets).
   --  @param Options The parse options.
   --  @return The parsed forward path, or a failure.
   function Parse_Forward_Path
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Forward_Path_Result;

   --  The mailbox of the forward path.
   --  @param Item The forward path.
   --  @return The envelope mailbox.
   function Mailbox (Item : Forward_Path) return Envelope_Mailbox;

   --  The wire form "<local@domain>".
   --  @param Item The forward path.
   --  @return The serialized forward path.
   function Serialize (Item : Forward_Path) return String;

   ---------------------------------------------------------------------------
   --  Header mailbox, group, and header address
   ---------------------------------------------------------------------------

   --  A header mailbox: an envelope mailbox plus an optional UTF-8 display name.
   --  The display name is presentation only and never affects the SMTP envelope.
   type Header_Mailbox is private;

   --  The result of parsing a header mailbox.
   type Header_Mailbox_Result is private;

   --  Whether the parse succeeded.
   function Is_Success (R : Header_Mailbox_Result) return Boolean;

   --  The parsed header mailbox. Only valid on success.
   function Value (R : Header_Mailbox_Result) return Header_Mailbox
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Header_Mailbox_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Build a header mailbox with an optional display name.
   --  @param Mailbox The envelope mailbox.
   --  @param Display_Name The optional UTF-8 display name ("" for none).
   --  @return The header mailbox.
   function Make_Header_Mailbox
     (Mailbox      : Envelope_Mailbox;
      Display_Name : String := "") return Header_Mailbox;

   --  Parse a header mailbox: "Display Name <local@domain>" or a bare
   --  "local@domain".
   --  @param Source The header-mailbox text.
   --  @param Options The parse options.
   --  @return The parsed header mailbox, or a failure.
   function Parse_Header_Mailbox
     (Source  : String;
      Options : Parse_Options := Default_Options)
      return Header_Mailbox_Result;

   --  The envelope mailbox part (the envelope semantics).
   --  @param Item The header mailbox.
   --  @return The envelope mailbox.
   function Mailbox (Item : Header_Mailbox) return Envelope_Mailbox;

   --  Whether a display name is present.
   --  @param Item The header mailbox.
   --  @return True when a display name was set.
   function Has_Display_Name (Item : Header_Mailbox) return Boolean;

   --  The display name. Only valid when Has_Display_Name.
   --  @param Item The header mailbox.
   --  @return The UTF-8 display name.
   function Display_Name (Item : Header_Mailbox) return String
     with Pre => Has_Display_Name (Item);

   --  The most a single address group may hold.
   Max_Group_Members : constant := 32;

   --  A named (possibly empty) header address group. A group is a header-only
   --  construct and is never a valid SMTP envelope path.
   type Address_Group is private;

   --  Build an empty group with a display name.
   --  @param Name The group's display name.
   --  @return An empty group.
   function Empty_Group (Name : String) return Address_Group;

   --  Append a member to a group, up to Max_Group_Members. When the group is
   --  full the member is dropped and the group is returned unchanged.
   --  @param Group The group to extend.
   --  @param Member The header mailbox to add.
   --  @return The group with Member appended when there is room.
   function Add_Member
     (Group  : Address_Group;
      Member : Header_Mailbox) return Address_Group;

   --  The group's display name.
   --  @param Item The group.
   --  @return The name.
   function Group_Name (Item : Address_Group) return String;

   --  Whether the group has no members.
   --  @param Item The group.
   --  @return True when the group is empty.
   function Is_Empty (Item : Address_Group) return Boolean;

   --  The number of members.
   --  @param Item The group.
   --  @return The member count.
   function Member_Count (Item : Address_Group) return Natural;

   --  The member at a one-based index.
   --  @param Item The group.
   --  @param Index The one-based member position.
   --  @return The member header mailbox.
   function Member (Item : Address_Group; Index : Positive) return Header_Mailbox
     with Pre => Index <= Member_Count (Item);

   --  A header address: either a single header mailbox or an address group.
   --  Neither is an SMTP path; a group in particular can never be an envelope
   --  path.
   type Header_Address is private;

   --  Wrap a header mailbox as a header address.
   --  @param Item The header mailbox.
   --  @return The header address.
   function From_Mailbox (Item : Header_Mailbox) return Header_Address;

   --  Wrap a group as a header address.
   --  @param Item The address group.
   --  @return The header address.
   function From_Group (Item : Address_Group) return Header_Address;

   --  Whether the header address is a group.
   --  @param Item The header address.
   --  @return True for a group, False for a single mailbox.
   function Is_Group (Item : Header_Address) return Boolean;

   --  The mailbox. Only valid when the address is not a group.
   --  @param Item The header address.
   --  @return The header mailbox.
   function As_Mailbox (Item : Header_Address) return Header_Mailbox
     with Pre => not Is_Group (Item);

   --  The group. Only valid when the address is a group.
   --  @param Item The header address.
   --  @return The address group.
   function As_Group (Item : Header_Address) return Address_Group
     with Pre => Is_Group (Item);

private

   ---------------------------------------------------------------------------
   --  Bounded storage
   ---------------------------------------------------------------------------

   Max_Local_Octets   : constant := 128;
   Max_Domain_Octets  : constant := 255;
   Max_Literal_Octets : constant := 64;
   Max_Display_Octets : constant := 200;
   Max_Group_Name_Oct : constant := 128;

   package Local_Store is new Smtplib.Text.Bounded (Max_Local_Octets);
   package Domain_Store is new Smtplib.Text.Bounded (Max_Domain_Octets);
   package Literal_Store is new Smtplib.Text.Bounded (Max_Literal_Octets);
   package Display_Store is new Smtplib.Text.Bounded (Max_Display_Octets);
   package Group_Name_Store is new Smtplib.Text.Bounded (Max_Group_Name_Oct);

   type Local_Part is record
      Content       : Local_Store.Bounded_String := Local_Store.Empty;
      Needs_Quoting : Boolean := False;
      Non_Ascii     : Boolean := False;
   end record;

   type Domain is record
      Text      : Domain_Store.Bounded_String := Domain_Store.Empty;
      Non_Ascii : Boolean := False;
   end record;

   type Address_Literal is record
      --  Text is stored without the surrounding brackets; for an IPv6 literal it
      --  keeps the "IPv6:" tag.
      Text : Literal_Store.Bounded_String := Literal_Store.Empty;
      Kind : Literal_Kind := General_Literal;
   end record;

   type Mailbox_Domain (Is_Literal : Boolean := False) is record
      case Is_Literal is
         when False =>
            Dom : Domain;
         when True =>
            Lit : Address_Literal;
      end case;
   end record;

   type Envelope_Mailbox is record
      Local  : Local_Part;
      Domain : Mailbox_Domain;
   end record;

   type Reverse_Path (Is_Null : Boolean := True) is record
      case Is_Null is
         when True =>
            null;
         when False =>
            Mbox : Envelope_Mailbox;
      end case;
   end record;

   Null_Reverse_Path : constant Reverse_Path := (Is_Null => True);

   type Forward_Path is record
      Mbox : Envelope_Mailbox;
   end record;

   type Header_Mailbox is record
      Mbox        : Envelope_Mailbox;
      Has_Display : Boolean := False;
      Display     : Display_Store.Bounded_String := Display_Store.Empty;
   end record;

   type Member_Array is array (1 .. Max_Group_Members) of Header_Mailbox;

   type Address_Group is record
      Name    : Group_Name_Store.Bounded_String := Group_Name_Store.Empty;
      Count   : Natural := 0;
      Members : Member_Array := [others => <>];
   end record;

   type Header_Address (Is_Group : Boolean := False) is record
      case Is_Group is
         when False =>
            Mbox : Header_Mailbox;
         when True =>
            Grp : Address_Group;
      end case;
   end record;

   --  Parse result carriers: a value on success, else a structured error.

   type Local_Part_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Local_Part;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   type Domain_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Domain;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   type Address_Literal_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Address_Literal;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   type Mailbox_Domain_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Mailbox_Domain;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   type Envelope_Mailbox_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Envelope_Mailbox;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   type Reverse_Path_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Reverse_Path;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   type Forward_Path_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Forward_Path;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   type Header_Mailbox_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Header_Mailbox;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

end Smtplib.Addresses;
