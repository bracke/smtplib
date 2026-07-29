--  Smtplib.Envelopes -- the SMTP transaction envelope and DSN model
--  (section 11).
--
--  An envelope pairs a reverse path with an ordered list of recipients. The
--  reverse path may be the null reverse path "<>" -- a real typed value, never
--  an empty forward path (invariant ENV-001). Every recipient carries a
--  non-null forward path (invariant ENV-002), the DSN options for that
--  recipient, and a stable transaction-local identifier assigned at insertion
--  and preserved for the envelope's whole life (invariant ENV-003). Recipients
--  keep their insertion order and any duplicates; the envelope never
--  deduplicates (invariant ENV-004).
--
--  DSN support covers RET=HDRS/FULL (return-content), ENVID, NOTIFY, and ORCPT.
--  A NOTIFY set containing NEVER may contain nothing else; the notification-set
--  constructor enforces that exclusion. ENVID and ORCPT are carried through the
--  xtext codec (Smtplib.Xtext) so they survive transport byte-exactly.
--
--  The semantic envelope deliberately stores no capability-derived, serialized
--  parameters (BODY, SIZE, SMTPUTF8): those are produced later by transaction
--  preparation, not here.
with Smtplib.Addresses;
with Smtplib.Errors;
with Smtplib.Text;

package Smtplib.Envelopes is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Recipient identifier
   ---------------------------------------------------------------------------

   --  A stable, transaction-local recipient identifier. It is assigned when a
   --  recipient is added and never changes, so it can key replies, results, and
   --  submission outcomes back to the recipient throughout the transaction.
   type Recipient_Id is private;

   --  The one-based ordinal number of a recipient identifier.
   --  @param Id The identifier.
   --  @return Its ordinal number.
   function Id_Number (Id : Recipient_Id) return Positive;

   --  Whether two identifiers denote the same recipient.
   --  @param Left The first identifier.
   --  @param Right The second identifier.
   --  @return True when they are equal.
   overriding function "=" (Left, Right : Recipient_Id) return Boolean;

   ---------------------------------------------------------------------------
   --  Notification set (DSN NOTIFY)
   ---------------------------------------------------------------------------

   --  A DSN NOTIFY condition. NEVER is mutually exclusive with the others.
   type Dsn_Notify is (Notify_Never, Notify_Success, Notify_Failure, Notify_Delay);

   --  A selection of NOTIFY conditions passed to the constructor.
   type Notify_Selection is array (Dsn_Notify) of Boolean
     with Default_Component_Value => False;

   --  A validated DSN NOTIFY set. It is one of: unspecified (no NOTIFY sent),
   --  NEVER alone, or a non-empty subset of {SUCCESS, FAILURE, DELAY}.
   type Notification_Set is private;

   --  The unspecified notification set: no NOTIFY parameter is emitted.
   Unspecified_Notification : constant Notification_Set;

   --  The NEVER notification set.
   Never_Notification : constant Notification_Set;

   --  The result of building a notification set: the set, or an error when
   --  NEVER was combined with another condition.
   type Notification_Result is private;

   --  Whether the notification set was built successfully.
   function Is_Success (R : Notification_Result) return Boolean;

   --  The built set. Only valid on success.
   function Value (R : Notification_Result) return Notification_Set
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Notification_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Build a notification set from a selection. NEVER combined with any other
   --  condition is rejected. An all-false selection yields the unspecified set.
   --  @param Selection The chosen NOTIFY conditions.
   --  @return The set, or a failure when NEVER is combined with others.
   function Make_Notification (Selection : Notify_Selection) return Notification_Result;

   --  Whether no NOTIFY parameter should be emitted.
   --  @param Item The notification set.
   --  @return True when unspecified.
   function Is_Unspecified (Item : Notification_Set) return Boolean;

   --  Whether the set is NEVER.
   --  @param Item The notification set.
   --  @return True when the set is NEVER.
   function Is_Never (Item : Notification_Set) return Boolean;

   --  Whether the set requests notification for a given condition.
   --  @param Item The notification set.
   --  @param Condition The condition to test.
   --  @return True when Condition is requested.
   function Notifies_On
     (Item : Notification_Set; Condition : Dsn_Notify) return Boolean;

   --  The NOTIFY parameter text ("", "NEVER", or a comma-separated subset of
   --  "SUCCESS,FAILURE,DELAY" in that fixed order).
   --  @param Item The notification set.
   --  @return The NOTIFY parameter value.
   function To_Parameter (Item : Notification_Set) return String;

   ---------------------------------------------------------------------------
   --  Envelope identifier (DSN ENVID)
   ---------------------------------------------------------------------------

   --  A DSN envelope identifier (ENVID). Its raw value is printable US-ASCII;
   --  it is carried on the wire xtext-encoded.
   type Envelope_Id is private;

   --  The absent envelope identifier.
   No_Envelope_Id : constant Envelope_Id;

   --  The result of building an envelope identifier.
   type Envelope_Id_Result is private;

   --  Whether the identifier was built successfully.
   function Is_Success (R : Envelope_Id_Result) return Boolean;

   --  The built identifier. Only valid on success.
   function Value (R : Envelope_Id_Result) return Envelope_Id
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Envelope_Id_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Build an envelope identifier from a raw printable-ASCII value.
   --  @param Value The raw identifier (printable US-ASCII, at most 100 octets).
   --  @return The identifier, or a failure describing the fault.
   function Make_Envelope_Id (Value : String) return Envelope_Id_Result;

   --  Whether an envelope identifier is present.
   --  @param Item The envelope identifier.
   --  @return True when present.
   function Is_Present (Item : Envelope_Id) return Boolean;

   --  The raw (unencoded) identifier value. Only valid when present.
   --  @param Item The envelope identifier.
   --  @return The raw value.
   function Raw_Value (Item : Envelope_Id) return String
     with Pre => Is_Present (Item);

   --  The xtext-encoded ENVID parameter value. Only valid when present.
   --  @param Item The envelope identifier.
   --  @return The xtext encoding of the raw value.
   function To_Xtext (Item : Envelope_Id) return String
     with Pre => Is_Present (Item);

   ---------------------------------------------------------------------------
   --  Original recipient (DSN ORCPT)
   ---------------------------------------------------------------------------

   --  A DSN original recipient (ORCPT): an address type plus an address. It is
   --  carried on the wire as the xtext encoding of "addr-type;address".
   type Original_Recipient is private;

   --  The absent original recipient.
   No_Original_Recipient : constant Original_Recipient;

   --  The result of building an original recipient.
   type Original_Recipient_Result is private;

   --  Whether it was built successfully.
   function Is_Success (R : Original_Recipient_Result) return Boolean;

   --  The built value. Only valid on success.
   function Value (R : Original_Recipient_Result) return Original_Recipient
     with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Original_Recipient_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Build an original recipient. The address type defaults to "rfc822".
   --  @param Address The original recipient address (printable US-ASCII).
   --  @param Addr_Type The address-type token (a valid atom, default "rfc822").
   --  @return The value, or a failure describing the fault.
   function Make_Original_Recipient
     (Address   : String;
      Addr_Type : String := "rfc822") return Original_Recipient_Result;

   --  Whether an original recipient is present.
   --  @param Item The original recipient.
   --  @return True when present.
   function Is_Present (Item : Original_Recipient) return Boolean;

   --  The address type. Only valid when present.
   --  @param Item The original recipient.
   --  @return The address-type token.
   function Addr_Type (Item : Original_Recipient) return String
     with Pre => Is_Present (Item);

   --  The address. Only valid when present.
   --  @param Item The original recipient.
   --  @return The address.
   function Address (Item : Original_Recipient) return String
     with Pre => Is_Present (Item);

   --  The xtext-encoded ORCPT parameter value ("addr-type;address"). Only valid
   --  when present.
   --  @param Item The original recipient.
   --  @return The xtext encoding.
   function To_Xtext (Item : Original_Recipient) return String
     with Pre => Is_Present (Item);

   ---------------------------------------------------------------------------
   --  Recipient and envelope options
   ---------------------------------------------------------------------------

   --  DSN options attached to one recipient.
   type Recipient_Options is record
      Notify : Notification_Set;
      Orcpt  : Original_Recipient;
   end record;

   --  The default recipient options: no NOTIFY, no ORCPT.
   Default_Recipient_Options : constant Recipient_Options;

   --  The DSN return-content option (RET).
   type Return_Content_Option is (Return_Unspecified, Return_Headers, Return_Full);

   --  DSN options attached to the whole envelope.
   type Envelope_Options is record
      Return_Content : Return_Content_Option := Return_Unspecified;
      Envid          : Envelope_Id;
   end record;

   --  The default envelope options: no RET, no ENVID.
   Default_Envelope_Options : constant Envelope_Options;

   ---------------------------------------------------------------------------
   --  Envelope recipient
   ---------------------------------------------------------------------------

   --  One recipient of an envelope: a non-null forward path, its DSN options,
   --  and its stable identifier.
   type Envelope_Recipient is private;

   --  The recipient's forward path.
   --  @param Item The recipient.
   --  @return The forward path.
   function Path (Item : Envelope_Recipient) return Smtplib.Addresses.Forward_Path;

   --  The recipient's DSN options.
   --  @param Item The recipient.
   --  @return The recipient options.
   function Options (Item : Envelope_Recipient) return Recipient_Options;

   --  The recipient's stable identifier.
   --  @param Item The recipient.
   --  @return The identifier.
   function Id (Item : Envelope_Recipient) return Recipient_Id;

   ---------------------------------------------------------------------------
   --  Envelope
   ---------------------------------------------------------------------------

   --  The most recipients an envelope may hold.
   Max_Recipients : constant := 128;

   --  An SMTP transaction envelope: a reverse path, envelope-wide DSN options,
   --  and an ordered list of recipients.
   type Envelope is private;

   --  The result of adding a recipient: the extended envelope, or an error when
   --  the recipient limit is reached.
   type Add_Result is private;

   --  Whether the recipient was added successfully.
   function Is_Success (R : Add_Result) return Boolean;

   --  The extended envelope. Only valid on success.
   function Value (R : Add_Result) return Envelope with Pre => Is_Success (R);

   --  The failure error. Only valid on failure.
   function Error (R : Add_Result) return Smtplib.Errors.Error
     with Pre => not Is_Success (R);

   --  Create an envelope with a reverse path and envelope-wide options, and no
   --  recipients yet.
   --  @param Reverse_Path The reverse path (possibly the null reverse path).
   --  @param Options The envelope-wide DSN options.
   --  @return The new, recipient-less envelope.
   function Create_Envelope
     (Reverse_Path : Smtplib.Addresses.Reverse_Path;
      Options      : Envelope_Options := Default_Envelope_Options) return Envelope;

   --  Add a recipient, assigning it the next stable identifier. Insertion order
   --  and duplicates are preserved; nothing is deduplicated. Fails when the
   --  recipient limit is reached.
   --  @param Env The envelope to extend.
   --  @param Path The recipient's forward path.
   --  @param Options The recipient's DSN options.
   --  @return The extended envelope, or a failure when full.
   function Add_Recipient
     (Env     : Envelope;
      Path    : Smtplib.Addresses.Forward_Path;
      Options : Recipient_Options := Default_Recipient_Options) return Add_Result;

   --  The envelope's reverse path.
   --  @param Env The envelope.
   --  @return The reverse path.
   function Reverse_Path
     (Env : Envelope) return Smtplib.Addresses.Reverse_Path;

   --  The envelope-wide DSN options.
   --  @param Env The envelope.
   --  @return The envelope options.
   function Options (Env : Envelope) return Envelope_Options;

   --  The number of recipients.
   --  @param Env The envelope.
   --  @return The recipient count.
   function Recipient_Count (Env : Envelope) return Natural;

   --  The recipient at a one-based position (insertion order).
   --  @param Env The envelope.
   --  @param Index The one-based position.
   --  @return The recipient at Index.
   function Recipient
     (Env : Envelope; Index : Positive) return Envelope_Recipient
     with Pre => Index <= Recipient_Count (Env);

private

   ---------------------------------------------------------------------------
   --  Recipient identifier
   ---------------------------------------------------------------------------

   type Recipient_Id is record
      Number : Positive := 1;
   end record;

   ---------------------------------------------------------------------------
   --  Notification set
   ---------------------------------------------------------------------------

   type Notify_State is (State_Unspecified, State_Never, State_Conditions);

   type Condition_Flags is array (Dsn_Notify) of Boolean
     with Default_Component_Value => False;

   type Notification_Set is record
      State : Notify_State := State_Unspecified;
      Flags : Condition_Flags := [others => False];
   end record;

   Unspecified_Notification : constant Notification_Set :=
     (State => State_Unspecified, Flags => [others => False]);

   Never_Notification : constant Notification_Set :=
     (State => State_Never, Flags => [Notify_Never => True, others => False]);

   type Notification_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Notification_Set;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   ---------------------------------------------------------------------------
   --  Envelope identifier
   ---------------------------------------------------------------------------

   Max_Envid_Octets : constant := 100;

   package Envid_Store is new Smtplib.Text.Bounded (Max_Envid_Octets);

   type Envelope_Id is record
      Present : Boolean := False;
      Raw     : Envid_Store.Bounded_String := Envid_Store.Empty;
   end record;

   No_Envelope_Id : constant Envelope_Id :=
     (Present => False, Raw => <>);

   type Envelope_Id_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Envelope_Id;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   ---------------------------------------------------------------------------
   --  Original recipient
   ---------------------------------------------------------------------------

   Max_Orcpt_Address_Octets : constant := 256;
   Max_Addr_Type_Octets     : constant := 32;

   package Orcpt_Address_Store is new Smtplib.Text.Bounded (Max_Orcpt_Address_Octets);
   package Addr_Type_Store is new Smtplib.Text.Bounded (Max_Addr_Type_Octets);

   type Original_Recipient is record
      Present   : Boolean := False;
      Addr_Type : Addr_Type_Store.Bounded_String := Addr_Type_Store.Empty;
      Address   : Orcpt_Address_Store.Bounded_String := Orcpt_Address_Store.Empty;
   end record;

   No_Original_Recipient : constant Original_Recipient :=
     (Present => False, Addr_Type => <>, Address => <>);

   type Original_Recipient_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Original_Recipient;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

   ---------------------------------------------------------------------------
   --  Options with private defaults
   ---------------------------------------------------------------------------

   Default_Recipient_Options : constant Recipient_Options :=
     (Notify => <>, Orcpt => <>);

   Default_Envelope_Options : constant Envelope_Options :=
     (Return_Content => Return_Unspecified, Envid => <>);

   ---------------------------------------------------------------------------
   --  Envelope recipient and envelope
   ---------------------------------------------------------------------------

   type Envelope_Recipient is record
      Path    : Smtplib.Addresses.Forward_Path;
      Options : Recipient_Options := Default_Recipient_Options;
      Id      : Recipient_Id := (Number => 1);
   end record;

   type Recipient_Array is array (1 .. Max_Recipients) of Envelope_Recipient;

   type Envelope is record
      Reverse_Path : Smtplib.Addresses.Reverse_Path :=
        Smtplib.Addresses.Null_Reverse_Path;
      Options      : Envelope_Options := Default_Envelope_Options;
      Count        : Natural := 0;
      Next_Id      : Positive := 1;
      Recipients   : Recipient_Array := [others => <>];
   end record;

   type Add_Result (Ok : Boolean := False) is record
      case Ok is
         when True  => The_Value : Envelope;
         when False => The_Error : Smtplib.Errors.Error;
      end case;
   end record;

end Smtplib.Envelopes;
