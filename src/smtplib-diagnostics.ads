--  Smtplib.Diagnostics -- diagnostic event values, privacy modes, and the
--  redaction filter (sections 41 and 63).
--
--  This package holds only the diagnostic value types and the pure redaction
--  filter. Sinks and emission wiring are deliberately deferred to a later phase;
--  the redaction filter exists NOW so that no later layer can ever log a secret
--  before the redaction machinery is built (section 63).
--
--  A diagnostic event is typed, locale-neutral, bounded (invariant CORE-003),
--  and non-authoritative: it never carries protocol meaning. Each structured
--  field declares a sensitivity, and Redact scrubs fields according to the
--  active privacy mode. Under the default Metadata_Minimal mode, no secret,
--  body, full address, subject, filename, or path value is ever emitted.
with Smtplib.Errors;
with Smtplib.Text;

package Smtplib.Diagnostics is

   pragma Preelaborate;

   --  What a diagnostic event reports. Non-authoritative and free of protocol
   --  meaning.
   type Event_Kind is
     (Session_Opened,
      Connection_Attempted,
      Greeting_Received,
      Capabilities_Negotiated,
      Tls_Established,
      Authentication_Attempted,
      Sender_Announced,
      Recipient_Announced,
      Content_Transferred,
      Reply_Received,
      Transaction_Completed,
      Session_Closed,
      Failure_Observed);

   --  How much of a diagnostic event may reach an external sink (section 41).
   type Privacy_Mode is
     (Metadata_Minimal,
      --  The default: emit only non-sensitive metadata.
      Redacted_Addresses,
      --  Emit metadata but redact addresses, paths, and secrets.
      Full_Except_Secrets);
      --  Emit everything except secrets.

   --  The sensitivity of a diagnostic field, used to drive redaction.
   type Field_Sensitivity is
     (Public_Field,
      --  Non-sensitive metadata (counts, phases, codes).
      Address_Field,
      --  A mailbox or full address.
      Subject_Field,
      --  A message subject.
      Filename_Field,
      --  An attachment or content filename.
      Path_Field,
      --  A filesystem path.
      Body_Field,
      --  Message body content.
      Secret_Field);
      --  A credential or other secret.

   --  The marker substituted for a redacted field value.
   Redaction_Marker : constant String := "[redacted]";

   --  Longest stored field name, in characters.
   Max_Field_Name_Length : constant := 64;

   --  Longest stored field value, in characters.
   Max_Field_Value_Length : constant := 256;

   --  Most structured fields an event may carry.
   Max_Fields : constant := 16;

   subtype Field_Index is Positive range 1 .. Max_Fields;
   subtype Field_Range is Natural range 0 .. Max_Fields;

   --  An immutable, bounded diagnostic event.
   type Event is private;

   --  Construct an event with no fields.
   --  @param Kind What the event reports.
   --  @param Phase The operation phase the event was raised in.
   --  @return The constructed event.
   function Make_Event
     (Kind  : Event_Kind;
      Phase : Errors.Operation_Phase) return Event;

   --  Return a copy of Source with one more structured field. If the field
   --  list is full the field is dropped (the event stays bounded). Name and
   --  Value are truncated to their capacities.
   --  @param Source The event to extend.
   --  @param Name The field name.
   --  @param Value The field value.
   --  @param Sensitivity The field's sensitivity, driving later redaction.
   --  @return A copy of Source with the field appended when there is room.
   function With_Field
     (Source      : Event;
      Name        : String;
      Value       : String;
      Sensitivity : Field_Sensitivity := Public_Field) return Event;

   --  What the event reports.
   --  @param E The event to inspect.
   --  @return The event kind.
   function Kind (E : Event) return Event_Kind;

   --  The operation phase the event was raised in.
   --  @param E The event to inspect.
   --  @return The operation phase.
   function Phase (E : Event) return Errors.Operation_Phase;

   --  How many structured fields the event carries.
   --  @param E The event to inspect.
   --  @return The field count.
   function Field_Count (E : Event) return Field_Range;

   --  The name of the field at Index.
   --  @param E The event to inspect.
   --  @param Index The one-based field position.
   --  @return The field name.
   function Field_Name (E : Event; Index : Field_Index) return String
     with Pre => Index <= Field_Count (E);

   --  The value of the field at Index.
   --  @param E The event to inspect.
   --  @param Index The one-based field position.
   --  @return The field value.
   function Field_Value (E : Event; Index : Field_Index) return String
     with Pre => Index <= Field_Count (E);

   --  The sensitivity of the field at Index.
   --  @param E The event to inspect.
   --  @param Index The one-based field position.
   --  @return The field sensitivity.
   function Field_Sensitivity_Of (E : Event; Index : Field_Index)
     return Field_Sensitivity
     with Pre => Index <= Field_Count (E);

   --  Scrub an event for the given privacy mode. This is a pure function: it
   --  returns a new event whose sensitive field values are replaced with the
   --  redaction marker. Under Metadata_Minimal every non-public field is
   --  redacted; under Redacted_Addresses addresses, paths, and secrets are
   --  redacted; under Full_Except_Secrets only secrets are redacted. Field
   --  names and structure are preserved so the event stays useful.
   --  @param E The event to scrub.
   --  @param Mode The active privacy mode.
   --  @return A redacted copy of E.
   function Redact (E : Event; Mode : Privacy_Mode) return Event;

private

   package Field_Names is new Smtplib.Text.Bounded (Max_Field_Name_Length);
   package Field_Values is new Smtplib.Text.Bounded (Max_Field_Value_Length);

   type Field_Record is record
      Name        : Field_Names.Bounded_String := Field_Names.Empty;
      Value       : Field_Values.Bounded_String := Field_Values.Empty;
      Sensitivity : Field_Sensitivity := Public_Field;
   end record;

   type Field_Storage is array (Field_Index) of Field_Record;

   type Event is record
      Kind        : Event_Kind := Failure_Observed;
      Phase       : Errors.Operation_Phase := Errors.Configuration_Phase;
      Field_Total : Field_Range := 0;
      Fields      : Field_Storage := [others => <>];
   end record;

end Smtplib.Diagnostics;
