--  Smtplib.Errors -- immutable, bounded, structured error values (section 8).
--
--  Ordinary operational failures are represented as values of this type, never
--  as exceptions (invariant CORE-001). An error carries a stable machine
--  classification -- kind, domain, and operation phase -- a locale-neutral
--  dotted message key, bounded structured arguments, transient and retryable
--  classifications, an optional context string, and an optional bounded causal
--  chain of the errors that led to it.
--
--  The core never localizes text: it stores only the message key and its
--  arguments. Presentation-layer code turns a key plus arguments into a
--  localized message; the library itself never does.
--
--  Everything here is bounded (invariant CORE-003): the argument list, the
--  causal chain, and every string have fixed compile-time capacities. There is
--  no recursion and no heap; the causal chain is a flat, depth-capped array.
with Smtplib.Text;

package Smtplib.Errors is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Classification enumerations
   ---------------------------------------------------------------------------

   --  A stable, machine-readable classification of what went wrong. Kept
   --  general so it is stable across releases; the domain and message key
   --  carry the specifics.
   type Error_Kind is
     (Invalid_Input,
      Not_Supported,
      Limit_Exceeded,
      Malformed_Input,
      Timeout,
      Cancelled,
      Rejected,
      Unavailable,
      Verification_Failed,
      Permission_Denied,
      Conflict,
      Internal_Error);

   --  The subsystem an error originates from (section 8). All sixteen domains.
   type Error_Domain is
     (Configuration_Domain,
      Address_Domain,
      Envelope_Domain,
      Message_Domain,
      Serialization_Domain,
      Resolution_Domain,
      Network_Domain,
      Proxy_Domain,
      Tls_Domain,
      Smtp_Protocol_Domain,
      Authentication_Domain,
      Content_Source_Domain,
      Spooling_Domain,
      Cancellation_Domain,
      Callback_Domain,
      Internal_Domain);

   --  The operation phase during which an error occurred (section 8). All the
   --  phases the client passes through, from configuration to spooling.
   type Operation_Phase is
     (Configuration_Phase,
      Preparation_Phase,
      Resolution_Phase,
      Connection_Phase,
      Proxy_Phase,
      Tls_Phase,
      Greeting_Phase,
      Capability_Negotiation_Phase,
      Authentication_Phase,
      Sender_Phase,
      Recipient_Phase,
      Data_Command_Phase,
      Content_Transfer_Phase,
      Final_Acceptance_Phase,
      Reset_Phase,
      Quit_Phase,
      Retry_Phase,
      Pool_Phase,
      Serialization_Phase,
      Spooling_Phase);

   ---------------------------------------------------------------------------
   --  Bounds
   ---------------------------------------------------------------------------

   --  Longest stored message key, in characters.
   Max_Key_Length : constant := 128;

   --  Longest stored context string, in characters.
   Max_Context_Length : constant := 256;

   --  Longest stored argument name, in characters.
   Max_Argument_Name_Length : constant := 64;

   --  Longest stored argument value, in characters.
   Max_Argument_Value_Length : constant := 256;

   --  Most structured arguments an error may carry.
   Max_Arguments : constant := 8;

   --  Deepest causal chain an error may carry (section 9 causal-error-depth).
   Max_Cause_Depth : constant := 8;

   subtype Argument_Index is Positive range 1 .. Max_Arguments;
   subtype Argument_Range is Natural range 0 .. Max_Arguments;

   subtype Cause_Index is Positive range 1 .. Max_Cause_Depth;
   subtype Cause_Range is Natural range 0 .. Max_Cause_Depth;

   ---------------------------------------------------------------------------
   --  The error value
   ---------------------------------------------------------------------------

   --  An immutable structured error. Constructed with Make and refined with the
   --  With_Argument and Caused_By copy-builders; read with the accessors.
   type Error is private;

   --  Construct a base error.
   --  @param Kind The stable machine classification.
   --  @param Domain The originating subsystem.
   --  @param Phase The phase the error occurred in.
   --  @param Message_Key The locale-neutral dotted key (for example
   --     "smtplib.address.invalid-local-part"); truncated to Max_Key_Length.
   --  @param Transient Whether the condition is expected to be temporary.
   --  @param Retryable Whether retrying the operation could succeed.
   --  @param Context Optional extra context; empty means no context.
   --  @return The constructed error, with no arguments and no causes.
   function Make
     (Kind        : Error_Kind;
      Domain      : Error_Domain;
      Phase       : Operation_Phase;
      Message_Key : String;
      Transient   : Boolean := False;
      Retryable   : Boolean := False;
      Context     : String := "") return Error;

   --  Return a copy of Source with one more structured argument. If the
   --  argument list is already full the argument is dropped (the result stays
   --  bounded). Name and Value are truncated to their capacities.
   --  @param Source The error to extend.
   --  @param Name The argument name.
   --  @param Value The argument value.
   --  @return A copy of Source with the argument appended when there is room.
   function With_Argument
     (Source : Error;
      Name   : String;
      Value  : String) return Error;

   --  Return a copy of Outer whose causal chain records Cause. The chain is
   --  flattened -- Cause's own core followed by its causes -- and capped at
   --  Max_Cause_Depth; entries beyond the cap are dropped. No recursion, no
   --  heap.
   --  @param Outer The outer (more recent) error.
   --  @param Cause The underlying error that led to Outer.
   --  @return A copy of Outer carrying the flattened, depth-capped chain.
   function Caused_By (Outer : Error; Cause : Error) return Error;

   --  The stable machine classification.
   --  @param E The error to inspect.
   --  @return The error kind.
   function Kind (E : Error) return Error_Kind;

   --  The originating subsystem.
   --  @param E The error to inspect.
   --  @return The error domain.
   function Domain (E : Error) return Error_Domain;

   --  The phase the error occurred in.
   --  @param E The error to inspect.
   --  @return The operation phase.
   function Phase (E : Error) return Operation_Phase;

   --  The locale-neutral dotted message key.
   --  @param E The error to inspect.
   --  @return The stored message key.
   function Message_Key (E : Error) return String;

   --  Whether the condition is expected to be temporary.
   --  @param E The error to inspect.
   --  @return The transient classification.
   function Is_Transient (E : Error) return Boolean;

   --  Whether retrying the operation could succeed.
   --  @param E The error to inspect.
   --  @return The retryable classification.
   function Is_Retryable (E : Error) return Boolean;

   --  Whether a context string is present.
   --  @param E The error to inspect.
   --  @return True when Make was given a non-empty context.
   function Has_Context (E : Error) return Boolean;

   --  The context string. Only valid when Has_Context is True.
   --  @param E The error to inspect.
   --  @return The stored context string.
   function Context (E : Error) return String
     with Pre => Has_Context (E);

   --  How many structured arguments the error carries.
   --  @param E The error to inspect.
   --  @return The argument count.
   function Argument_Count (E : Error) return Argument_Range;

   --  The name of the argument at Index.
   --  @param E The error to inspect.
   --  @param Index The one-based argument position.
   --  @return The argument name.
   function Argument_Name (E : Error; Index : Argument_Index) return String
     with Pre => Index <= Argument_Count (E);

   --  The value of the argument at Index.
   --  @param E The error to inspect.
   --  @param Index The one-based argument position.
   --  @return The argument value.
   function Argument_Value (E : Error; Index : Argument_Index) return String
     with Pre => Index <= Argument_Count (E);

   --  How deep the causal chain is.
   --  @param E The error to inspect.
   --  @return The number of recorded causes (0 .. Max_Cause_Depth).
   function Cause_Depth (E : Error) return Cause_Range;

   --  The cause at Index as a standalone error (with an empty chain of its
   --  own). Only valid when Index is within the chain depth.
   --  @param E The error to inspect.
   --  @param Index The one-based position in the chain (1 is nearest).
   --  @return The recorded cause as an error value.
   function Cause (E : Error; Index : Cause_Index) return Error
     with Pre => Index <= Cause_Depth (E);

private

   package Keys is new Smtplib.Text.Bounded (Max_Key_Length);
   package Names is new Smtplib.Text.Bounded (Max_Argument_Name_Length);
   package Values is new Smtplib.Text.Bounded (Max_Argument_Value_Length);
   package Contexts is new Smtplib.Text.Bounded (Max_Context_Length);

   type Argument_Record is record
      Name  : Names.Bounded_String := Names.Empty;
      Value : Values.Bounded_String := Values.Empty;
   end record;

   type Argument_Storage is array (Argument_Index) of Argument_Record;

   --  The scalar-plus-text core of an error, without a chain of its own. Used
   --  both for the error itself and for each flattened cause slot.
   type Error_Core is record
      Kind        : Error_Kind := Internal_Error;
      Domain      : Error_Domain := Internal_Domain;
      Phase       : Operation_Phase := Configuration_Phase;
      Key         : Keys.Bounded_String := Keys.Empty;
      Transient   : Boolean := False;
      Retryable   : Boolean := False;
      Context_Set : Boolean := False;
      Context     : Contexts.Bounded_String := Contexts.Empty;
      Arg_Count   : Argument_Range := 0;
      Args        : Argument_Storage := [others => <>];
   end record;

   type Cause_Storage is array (Cause_Index) of Error_Core;

   type Error is record
      Core        : Error_Core;
      Cause_Total : Cause_Range := 0;
      Causes      : Cause_Storage := [others => <>];
   end record;

end Smtplib.Errors;
