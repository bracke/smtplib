--  Smtplib.Messages -- the message builder, the immutable finalized message,
--  and explicit envelope derivation (sections 21 and 22).
--
--  A caller composes a message with a MUTABLE builder -- dedicated typed
--  operations per known RFC 5322 field, never a generic "insert a standard
--  field by name" path -- and then FINALIZES it into an immutable Message.
--  Finalization validates the whole message and, on success, FREEZES it: the
--  Date, the Message-ID, and every MIME boundary delimiter are computed exactly
--  once, from injected providers, and stored in the finalized value. A finalized
--  message re-read for a retry therefore yields byte-identical Date, Message-ID,
--  and boundaries -- they are never regenerated (invariant MIME-003; seed
--  SUBMIT-002, message identity is stable).
--
--  Injected providers, never ambient state (invariant CORE-002): the core reads
--  no wall clock, no process id, and no global random. A Clock_Provider supplies
--  "now" for a Date the caller did not set; a Message_Id_Provider generates a
--  unique "<id-left@id-right>" when none was set; a Boundary_Provider supplies
--  the MIME boundary delimiters. Each is a statically linked, limited interface
--  passed explicitly to Finalize; a deterministic test double makes finalization
--  fully reproducible.
--
--  Ownership and size (important): a finalized Message composes a Header_Set and
--  a Mime_Tree and so is a large bounded value. It is therefore a LIMITED type:
--  it is never copied wholesale. Finalize fills it through an out parameter (no
--  giant by-value return), and every consumer takes it by "in" -- i.e. by
--  reference. The small frozen facts (Date, Message-ID, boundaries) and envelope
--  derivation are read without copying the message. The Fields and Body_Tree
--  accessors deliberately MATERIALIZE a copy of just that one sub-component for a
--  consumer (such as the Phase 11 serializer) that needs the standalone value;
--  the whole message is never duplicated.
--
--  Bcc handling (section 21): by default the Bcc recipients are retained as
--  SEMANTIC data for envelope derivation but the Bcc header is OMITTED from the
--  serialized message. An explicit policy can include the header instead; it is
--  never the default.
--
--  Envelope derivation (section 22) is a separate, explicit operation. The
--  message never implicitly carries an envelope. Derive_Envelope maps the
--  message to an Envelopes.Envelope: the reverse path is the Sender mailbox when
--  present, else the first From mailbox; the recipients are the union of To, Cc
--  and the semantic Bcc, in order, preserving duplicates (no dedup); an empty
--  recipient set is rejected. Deriving twice yields the same envelope, with the
--  same stable recipient identifiers.
--
--  Errors are values, not exceptions (invariant CORE-001): every fallible
--  operation returns a structured outcome carrying either the value or an
--  Errors.Error whose dotted key names the fault.
with Smtplib.Addresses;
with Smtplib.Envelopes;
with Smtplib.Errors;
with Smtplib.Headers;
with Smtplib.Mime;
with Smtplib.Text;

package Smtplib.Messages is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Injected providers (no ambient clock / pid / random)
   ---------------------------------------------------------------------------

   --  A wall-clock / date provider. Finalize calls it at most once, only to
   --  supply "now" for a Date the caller did not set. It is limited: a provider
   --  has identity and is never copied.
   type Clock_Provider is limited interface;

   --  Read the current instant as a header date.
   --  @param Provider The clock provider.
   --  @param Value The current date-time (with an explicit UTC offset).
   procedure Read_Now
     (Provider : in out Clock_Provider;
      Value    : out Smtplib.Headers.Header_Date) is abstract;

   --  A Message-ID provider. Finalize calls it at most once, only to generate a
   --  unique identifier when the caller did not set one. It must return a fresh
   --  "<id-left@id-right>" each call.
   type Message_Id_Provider is limited interface;

   --  Generate the next unique message identifier.
   --  @param Provider The identifier provider.
   --  @param Value The generated identifier.
   procedure Next_Message_Id
     (Provider : in out Message_Id_Provider;
      Value    : out Smtplib.Headers.Message_Id) is abstract;

   --  The most octets a MIME boundary delimiter may hold (RFC 2046 caps a
   --  boundary at 70 characters).
   Max_Boundary_Octets : constant := 70;

   --  A MIME multipart boundary delimiter, as supplied by a Boundary_Provider
   --  and frozen into the finalized message. It is the semantic delimiter text
   --  (the "--" prefix and CRLFs are added by the serializer, never stored here).
   type Boundary_Delimiter is private;

   --  Build a boundary delimiter from provider-supplied text, clamped to
   --  Max_Boundary_Octets.
   --  @param Text The delimiter characters.
   --  @return The delimiter value.
   function Make_Boundary (Text : String) return Boundary_Delimiter;

   --  The delimiter text.
   --  @param Item The delimiter.
   --  @return The stored characters.
   function To_String (Item : Boundary_Delimiter) return String;

   --  A boundary / random provider. Finalize calls it once per multipart entity,
   --  in node order, to assign that entity's frozen boundary delimiter. A
   --  deterministic provider yields deterministic delimiters.
   type Boundary_Provider is limited interface;

   --  Supply the next boundary delimiter.
   --  @param Provider The boundary provider.
   --  @param Value The next delimiter.
   procedure Next_Boundary
     (Provider : in out Boundary_Provider;
      Value    : out Boundary_Delimiter) is abstract;

   ---------------------------------------------------------------------------
   --  Operation outcome (values, not exceptions)
   ---------------------------------------------------------------------------

   --  The outcome of a fallible builder or finalize operation: success, or a
   --  structured error.
   type Build_Outcome is private;

   --  Whether the operation succeeded.
   --  @param Outcome The outcome to inspect.
   --  @return True on success.
   function Is_Success (Outcome : Build_Outcome) return Boolean;

   --  The failure error. Only valid on failure.
   --  @param Outcome The outcome to inspect.
   --  @return The structured error.
   function Error (Outcome : Build_Outcome) return Smtplib.Errors.Error
     with Pre => not Is_Success (Outcome);

   ---------------------------------------------------------------------------
   --  The mutable builder
   ---------------------------------------------------------------------------

   --  A mutable message builder. Dedicated typed setters accumulate the known
   --  RFC 5322 fields and the root MIME content; Finalize turns the builder into
   --  an immutable Message. The builder is limited: it is mutated in place and
   --  never copied.
   type Message_Builder is limited private;

   --  A fresh builder carrying the given header limits (applied to custom-field
   --  names and values, header count, and semantic length at finalization).
   --  @param Limits The header limits to enforce at finalization.
   --  @return A new, empty builder.
   function New_Builder
     (Limits : Smtplib.Headers.Header_Limits :=
        Smtplib.Headers.Default_Header_Limits) return Message_Builder;

   --  Set the From field (one or more mailboxes). Last write wins.
   procedure Set_From
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Mailbox_List);

   --  Set the Sender field (a single mailbox). Required when From has more than
   --  one mailbox. Last write wins.
   procedure Set_Sender
     (Builder : in out Message_Builder;
      Value   : Smtplib.Addresses.Header_Mailbox);

   --  Set the Reply-To field (an address list). Last write wins.
   procedure Set_Reply_To
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Address_List);

   --  Append one address to the To field. Fails (smtplib.message.too-many-
   --  addresses) when the To list is already at capacity.
   procedure Add_To
     (Builder : in out Message_Builder;
      Value   : Smtplib.Addresses.Header_Address;
      Outcome : out Build_Outcome);

   --  Append one address to the Cc field. Capacity rule as for Add_To.
   procedure Add_Cc
     (Builder : in out Message_Builder;
      Value   : Smtplib.Addresses.Header_Address;
      Outcome : out Build_Outcome);

   --  Append one address to the Bcc field. Capacity rule as for Add_To. Bcc is
   --  retained as semantic envelope data; whether its header is serialized is a
   --  finalize-time policy (default: omit the header).
   procedure Add_Bcc
     (Builder : in out Message_Builder;
      Value   : Smtplib.Addresses.Header_Address;
      Outcome : out Build_Outcome);

   --  Set the Subject field (validated semantic text). Last write wins.
   procedure Set_Subject
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Semantic_Text);

   --  Set the Date field explicitly. When left unset, Finalize supplies it from
   --  the injected clock (subject to the finalize policy).
   procedure Set_Date
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Header_Date);

   --  Set the Message-ID explicitly. When left unset, Finalize generates one
   --  from the injected provider (subject to the finalize policy).
   procedure Set_Message_Id
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Message_Id);

   --  Set the In-Reply-To field (a list of identifiers). Last write wins.
   procedure Set_In_Reply_To
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Message_Id_List);

   --  Set the References field (a list of identifiers). Last write wins.
   procedure Set_References
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Message_Id_List);

   --  Set the MIME-Version field. When left unset, Finalize records 1.0.
   procedure Set_Mime_Version
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Mime_Version);

   --  Set the root MIME content of the message. Last write wins.
   procedure Set_Mime_Root
     (Builder : in out Message_Builder;
      Value   : Smtplib.Mime.Mime_Tree);

   --  A synonym for Set_Mime_Root: the message body is the root MIME entity.
   procedure Set_Body
     (Builder : in out Message_Builder;
      Value   : Smtplib.Mime.Mime_Tree) renames Set_Mime_Root;

   --  Add a safe custom (unstructured) header field. The name and value are
   --  validated exactly as Smtplib.Headers.Add_Custom_Field validates them
   --  (ASCII non-reserved name, UTF-8 line-break-free value). There is
   --  deliberately no operation to insert a standard field by name; opaque
   --  fields go through the Headers.Unsafe API.
   --  @param Builder The builder to extend.
   --  @param Name The custom field name.
   --  @param Value The custom field value (UTF-8).
   --  @param Outcome Success, or the validation failure.
   procedure Add_Custom_Field
     (Builder : in out Message_Builder;
      Name    : String;
      Value   : String;
      Outcome : out Build_Outcome);

   ---------------------------------------------------------------------------
   --  Finalization policy
   ---------------------------------------------------------------------------

   --  Whether the Bcc header is written to the serialized message. The default
   --  omits it while keeping the Bcc recipients for envelope derivation.
   type Bcc_Policy is (Omit_Bcc_Header, Include_Bcc_Header);

   --  The policy Finalize applies.
   type Finalize_Policy is record
      --  Bcc header handling (default: omit, keep envelope semantics).
      Bcc : Bcc_Policy := Omit_Bcc_Header;
      --  When True and no Date was set, take "now" from the clock provider.
      --  When False and no Date was set, finalization fails.
      Generate_Date : Boolean := True;
      --  When True and no Message-ID was set, take one from the id provider.
      --  When False and no Message-ID was set, finalization fails.
      Generate_Message_Id : Boolean := True;
   end record;

   --  The default finalize policy: omit the Bcc header, generate a missing Date
   --  and a missing Message-ID.
   Default_Finalize_Policy : constant Finalize_Policy :=
     (Bcc                 => Omit_Bcc_Header,
      Generate_Date       => True,
      Generate_Message_Id => True);

   ---------------------------------------------------------------------------
   --  The immutable finalized message
   ---------------------------------------------------------------------------

   --  An immutable, finalized message: a frozen Header_Set, a frozen Mime_Tree,
   --  the frozen Date, Message-ID, and boundary delimiters, and the semantic Bcc
   --  recipients. It is a LIMITED type -- never copied wholesale -- filled by
   --  Finalize through an out parameter and read in place by "in" parameters.
   type Finalized_Message is limited private;

   --  Validate the builder and, on success, FREEZE it into Message. Validation
   --  fails (Outcome carries the error, Message is left empty) when:
   --    * From is absent (smtplib.message.missing-from);
   --    * From has multiple mailboxes but Sender is absent
   --      (smtplib.message.sender-required);
   --    * no Date was set and the policy forbids generating one
   --      (smtplib.message.missing-date);
   --    * no Message-ID was set and the policy forbids generating one
   --      (smtplib.message.missing-message-id);
   --    * no root MIME content was set (smtplib.message.missing-root) or the
   --      tree is not structurally valid (smtplib.message.invalid-root);
   --    * building the header set fails -- singleton multiplicity, header count,
   --      or a custom field (the Headers.* error is propagated).
   --  On success the Date, Message-ID, and every multipart boundary are computed
   --  ONCE from the injected providers and stored, so a later serialization
   --  reads identical values on every retry (invariant MIME-003). The providers
   --  are dispatched through their class-wide interfaces.
   --  @param Builder The composed builder (read only).
   --  @param Clock The clock provider (consulted only for a missing Date).
   --  @param Ids The Message-ID provider (consulted only for a missing ID).
   --  @param Boundaries The boundary provider (one delimiter per multipart).
   --  @param Message The finalized message, filled in place on success.
   --  @param Outcome Success, or the first validation failure.
   --  @param Policy The finalization policy.
   procedure Finalize
     (Builder    : Message_Builder;
      Clock      : in out Clock_Provider'Class;
      Ids        : in out Message_Id_Provider'Class;
      Boundaries : in out Boundary_Provider'Class;
      Message    : out Finalized_Message;
      Outcome    : out Build_Outcome;
      Policy     : Finalize_Policy := Default_Finalize_Policy);

   --  Whether Message holds a successfully finalized message (False for a
   --  default or failed-finalize value).
   --  @param Message The message to inspect.
   --  @return True when the message was finalized.
   function Is_Finalized (Message : Finalized_Message) return Boolean;

   --  The frozen Date. Only valid when Is_Finalized.
   --  @param Message The finalized message.
   --  @return The frozen date.
   function Finalized_Date
     (Message : Finalized_Message) return Smtplib.Headers.Header_Date
     with Pre => Is_Finalized (Message);

   --  The frozen Message-ID. Only valid when Is_Finalized.
   --  @param Message The finalized message.
   --  @return The frozen identifier.
   function Finalized_Message_Id
     (Message : Finalized_Message) return Smtplib.Headers.Message_Id
     with Pre => Is_Finalized (Message);

   --  The number of frozen boundary delimiters (one per multipart entity).
   --  @param Message The finalized message.
   --  @return The boundary count.
   function Boundary_Count (Message : Finalized_Message) return Natural;

   --  The node the Index-th frozen boundary belongs to (node order).
   --  @param Message The finalized message.
   --  @param Index The one-based boundary position.
   --  @return The multipart node index.
   function Boundary_Node
     (Message : Finalized_Message;
      Index   : Positive) return Smtplib.Mime.Node_Reference
     with Pre => Index <= Boundary_Count (Message);

   --  The Index-th frozen boundary delimiter text (byte-stable across retries).
   --  @param Message The finalized message.
   --  @param Index The one-based boundary position.
   --  @return The delimiter text.
   function Boundary
     (Message : Finalized_Message; Index : Positive) return String
     with Pre => Index <= Boundary_Count (Message);

   --  Whether the Bcc header is present in the serialized header set (per the
   --  finalize policy). The Bcc recipients are always retained for envelope
   --  derivation regardless of this.
   --  @param Message The finalized message.
   --  @return True when the Bcc header was included.
   function Bcc_Header_Present (Message : Finalized_Message) return Boolean;

   --  Materialize a copy of the finalized header set (for the serializer). This
   --  is the one deliberate by-value copy of a sub-component; the message itself
   --  is never copied. Only valid when Is_Finalized.
   --  @param Message The finalized message.
   --  @return A copy of the frozen header set.
   function Fields
     (Message : Finalized_Message) return Smtplib.Headers.Header_Set
     with Pre => Is_Finalized (Message);

   --  Materialize a copy of the root MIME tree (for the serializer). Only valid
   --  when Is_Finalized.
   --  @param Message The finalized message.
   --  @return A copy of the frozen MIME tree.
   function Body_Tree
     (Message : Finalized_Message) return Smtplib.Mime.Mime_Tree
     with Pre => Is_Finalized (Message);

   ---------------------------------------------------------------------------
   --  Envelope derivation (explicit, independent of the message)
   ---------------------------------------------------------------------------

   --  The outcome of deriving an envelope: the envelope, or a structured error.
   type Envelope_Outcome is private;

   --  Whether derivation succeeded.
   function Is_Success (Outcome : Envelope_Outcome) return Boolean;

   --  The derived envelope. Only valid on success.
   function Value (Outcome : Envelope_Outcome) return Smtplib.Envelopes.Envelope
     with Pre => Is_Success (Outcome);

   --  The failure error. Only valid on failure.
   function Error (Outcome : Envelope_Outcome) return Smtplib.Errors.Error
     with Pre => not Is_Success (Outcome);

   --  Derive the SMTP transaction envelope from a finalized message. The reverse
   --  path is the Sender mailbox when present, else the first From mailbox. The
   --  recipients are the union of To, Cc and the semantic Bcc, in that order,
   --  preserving duplicates (nothing is deduplicated); a group address
   --  contributes each of its member mailboxes in order. An empty recipient set
   --  is rejected (smtplib.message.no-recipients). Derivation is stable: the same
   --  message yields the same envelope with the same recipient identifiers.
   --  @param Message The finalized message (read by reference).
   --  @param Options Envelope-wide DSN options for the new envelope.
   --  @return The derived envelope, or a failure.
   function Derive_Envelope
     (Message : Finalized_Message;
      Options : Smtplib.Envelopes.Envelope_Options :=
        Smtplib.Envelopes.Default_Envelope_Options) return Envelope_Outcome
     with Pre => Is_Finalized (Message);

private

   ---------------------------------------------------------------------------
   --  Boundary delimiter
   ---------------------------------------------------------------------------

   package Boundary_Store is new Smtplib.Text.Bounded (Max_Boundary_Octets);

   type Boundary_Delimiter is record
      Text : Boundary_Store.Bounded_String := Boundary_Store.Empty;
   end record;

   ---------------------------------------------------------------------------
   --  Outcomes
   ---------------------------------------------------------------------------

   type Build_Outcome (Ok : Boolean := True) is record
      case Ok is
         when True  => null;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   type Envelope_Outcome (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Smtplib.Envelopes.Envelope;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   ---------------------------------------------------------------------------
   --  Custom-field storage for the builder
   ---------------------------------------------------------------------------

   Max_Custom_Name_Storage  : constant := 200;
   Max_Custom_Value_Storage : constant := 2_000;

   package Custom_Name_Store  is new Smtplib.Text.Bounded (Max_Custom_Name_Storage);
   package Custom_Value_Store is new Smtplib.Text.Bounded (Max_Custom_Value_Storage);

   type Builder_Custom_Field is record
      Name  : Custom_Name_Store.Bounded_String  := Custom_Name_Store.Empty;
      Value : Custom_Value_Store.Bounded_String := Custom_Value_Store.Empty;
   end record;

   Max_Builder_Custom_Fields : constant := 16;

   type Builder_Custom_Array is
     array (1 .. Max_Builder_Custom_Fields) of Builder_Custom_Field;

   ---------------------------------------------------------------------------
   --  The mutable builder
   ---------------------------------------------------------------------------

   type Message_Builder is limited record
      Limits : Smtplib.Headers.Header_Limits :=
        Smtplib.Headers.Default_Header_Limits;

      Has_From      : Boolean := False;
      From_Value    : Smtplib.Headers.Mailbox_List :=
        Smtplib.Headers.Empty_Mailbox_List;

      Has_Sender    : Boolean := False;
      Sender_Value  : Smtplib.Addresses.Header_Mailbox;

      Has_Reply_To  : Boolean := False;
      Reply_To_Value : Smtplib.Headers.Address_List :=
        Smtplib.Headers.Empty_Address_List;

      To_Value      : Smtplib.Headers.Address_List :=
        Smtplib.Headers.Empty_Address_List;
      Cc_Value      : Smtplib.Headers.Address_List :=
        Smtplib.Headers.Empty_Address_List;
      Bcc_Value     : Smtplib.Headers.Address_List :=
        Smtplib.Headers.Empty_Address_List;

      Has_Subject   : Boolean := False;
      Subject_Value : Smtplib.Headers.Semantic_Text;

      Has_Date      : Boolean := False;
      Date_Value    : Smtplib.Headers.Header_Date;

      Has_Message_Id : Boolean := False;
      Message_Id_Value : Smtplib.Headers.Message_Id;

      Has_In_Reply_To : Boolean := False;
      In_Reply_To_Value : Smtplib.Headers.Message_Id_List :=
        Smtplib.Headers.Empty_Message_Id_List;

      Has_References : Boolean := False;
      References_Value : Smtplib.Headers.Message_Id_List :=
        Smtplib.Headers.Empty_Message_Id_List;

      Has_Mime_Version : Boolean := False;
      Mime_Version_Value : Smtplib.Headers.Mime_Version :=
        Smtplib.Headers.Mime_Version_1_0;

      Has_Root      : Boolean := False;
      Root_Value    : Smtplib.Mime.Mime_Tree;

      Custom_Count  : Natural := 0;
      Customs       : Builder_Custom_Array := [others => <>];
   end record;

   ---------------------------------------------------------------------------
   --  Frozen boundaries
   ---------------------------------------------------------------------------

   --  Ceiling on frozen boundaries: at most one per MIME node, and the MIME
   --  layer caps a tree well below this.
   Max_Boundaries : constant := 32;

   type Boundary_Node_Array is
     array (1 .. Max_Boundaries) of Smtplib.Mime.Node_Reference;
   type Boundary_Value_Array is
     array (1 .. Max_Boundaries) of Boundary_Delimiter;

   ---------------------------------------------------------------------------
   --  The finalized message
   ---------------------------------------------------------------------------

   type Finalized_Message is limited record
      Present        : Boolean := False;
      Headers_Value  : Smtplib.Headers.Header_Set;
      Tree_Value     : Smtplib.Mime.Mime_Tree;
      Date_Value     : Smtplib.Headers.Header_Date;
      Message_Id_Value : Smtplib.Headers.Message_Id;
      Bcc_In_Header  : Boolean := False;
      Semantic_Bcc   : Smtplib.Headers.Address_List :=
        Smtplib.Headers.Empty_Address_List;
      Boundary_Total : Natural := 0;
      Boundary_Nodes : Boundary_Node_Array := [others => 0];
      Boundary_Values : Boundary_Value_Array := [others => <>];
   end record;

end Smtplib.Messages;
