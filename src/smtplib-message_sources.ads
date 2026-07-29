--  Smtplib.Message_Sources -- ownership-safe streaming content sources and
--  complete serialized-message sources (section 20).
--
--  This is the immutable streaming-content abstraction the SMTP engine consumes.
--  It sits BELOW the message builder (Phase 10) and the MIME layer (Phase 9):
--  those layers depend on it, never the reverse. A source is a limited handle
--  that REFERENCES its backing (a buffer, a file, an Ada stream, a provider, a
--  spool handle) and yields octets on demand; the bytes live behind the handle,
--  so a Message can hold a source without becoming a multi-megabyte by-value
--  record.
--
--  Two contracts are load-bearing.
--
--  SRC-001 -- a source declares its capabilities ONCE (at construction / open)
--  and they never change mid-stream: repeatability, size knowledge, seekability,
--  and content stability. The declaration is a small value inspected up front.
--
--  SRC-002 -- a Read never returns an endless succession of successful zero-byte
--  reads. Every Read reports a definite outcome: data delivered (at least one
--  octet), a clean end of stream, a timeout, a cancellation, or a failure. The
--  "at least one octet on Data_Available" half is enforced by the dispatching
--  postcondition on Read, so no implementation can report progress without
--  progress; a source with nothing to deliver and no clean end must report a
--  timeout or a failure, never Data_Available with zero octets.
--
--  Ownership: a source has one logical owner. A Single_Use source may be opened
--  successfully at most once; a Reopenable or Random_Access source may be
--  reopened for a retry. Reading past the end returns End_Of_Data, never a
--  failure. Close is idempotent.
--
--  All backing failures are reported as values: an Open outcome or a Read
--  outcome, with a structured Errors.Error available through Last_Error. No
--  provider exception ever escapes a source (invariant CORE-001).
with Smtplib.Errors;
with Smtplib.Network.Clocks;

package Smtplib.Message_Sources is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Capability declaration (SRC-001)
   ---------------------------------------------------------------------------

   --  Whether re-reads of a source yield byte-identical content.
   type Content_Stability is
     (Stable,     --  every read / reopen yields the identical octet sequence
      Volatile);  --  the content may differ between reads or reopens

   --  The stable capabilities a source declares up front (SRC-001). Repeatability
   --  and size reuse the foundational Source_Repeatability and Size_Estimate
   --  domains. The whole value is fixed for the source's life.
   type Source_Capabilities is record
      Repeatability : Source_Repeatability := Single_Use;
      Size          : Size_Estimate        := Unknown_Size;
      Seekable      : Boolean              := False;
      Stability     : Content_Stability    := Volatile;
   end record;

   ---------------------------------------------------------------------------
   --  Outcomes
   ---------------------------------------------------------------------------

   --  The definite outcome of Open. Exactly one applies.
   type Open_Outcome is
     (Opened,            --  the source is prepared and ready to read
      Already_Consumed,  --  a Single_Use source was already opened once
      Open_Failed);      --  the backing could not be prepared (see Last_Error)

   --  The definite outcome of a single Read. Exactly one applies; a read never
   --  reports "nothing happened" (SRC-002).
   type Read_Outcome is
     (Data_Available,   --  octets were placed in Into (Into'First .. Last)
      End_Of_Data,      --  the source ended cleanly; no further octets arrive
      Read_Timed_Out,   --  the operation deadline was reached before any data
      Read_Cancelled,   --  cancellation was requested before any data
      Read_Failed);     --  the backing failed (see Last_Error)

   --  The ambient inputs (clock, deadline, cancellation token, limits) of a
   --  blocking read, re-exported so a driver needs only this with-clause.
   subtype Operation_Context is Smtplib.Network.Clocks.Operation_Context;

   ---------------------------------------------------------------------------
   --  The content-source interface
   ---------------------------------------------------------------------------

   --  An ownership-safe streaming octet source. Limited: never copied or
   --  assigned, so a source has exactly one logical owner at all times.
   type Content_Source is limited interface;

   --  The source's stable capability declaration (SRC-001). It is fixed for the
   --  source's whole life and is safe to read before Open.
   --  @param Src The source to inspect.
   --  @return The declared capabilities.
   function Capabilities (Src : Content_Source) return Source_Capabilities
      is abstract;

   --  Prepare the source for reading, positioning at the start. A Single_Use
   --  source that was already opened reports Already_Consumed and is not
   --  reopened; a Reopenable or Random_Access source may be reopened for a
   --  retry. On Open_Failed the reason is available through Last_Error.
   --  @param Src The source, advanced in place.
   --  @param Context The ambient deadline, cancellation, and limits.
   --  @param Result The definite open outcome.
   procedure Open
     (Src     : in out Content_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome) is abstract;

   --  Read the next octets into Into. On Data_Available the delivered octets
   --  occupy Into (Into'First .. Last) with Last >= Into'First (at least one
   --  octet, SRC-002); on any other outcome Last is Into'First - 1 (an empty
   --  slice). A source with no data and no clean end reports Read_Timed_Out or
   --  Read_Failed -- never Data_Available with zero octets, and never an endless
   --  run of empty successful reads.
   --  @param Src The source, advanced in place.
   --  @param Into The buffer to fill.
   --  @param Last The index of the last octet written (Into'First - 1 if none).
   --  @param Status The definite read outcome.
   procedure Read
     (Src    : in out Content_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome) is abstract
     with Pre'Class  => Into'Length >= 1,
          Post'Class =>
       (if Status = Data_Available then Last >= Into'First else Last = Into'First - 1);

   --  Release the source's resources and mark it closed. Idempotent: a second
   --  Close on an already-closed source is a safe no-op and never fails.
   --  @param Src The source, closed in place.
   procedure Close (Src : in out Content_Source) is abstract;

   --  The structured error describing the most recent Open_Failed or Read_Failed.
   --  Only meaningful after such an outcome; before any failure it returns a
   --  generic internal error placeholder.
   --  @param Src The source to inspect.
   --  @return The last failure as a structured error value.
   function Last_Error (Src : Content_Source) return Smtplib.Errors.Error
      is abstract;

   ---------------------------------------------------------------------------
   --  Convenience accessors over the capability declaration
   ---------------------------------------------------------------------------

   --  The source's repeatability.
   function Repeatability
     (Src : Content_Source'Class) return Source_Repeatability
   is (Capabilities (Src).Repeatability);

   --  The source's size knowledge.
   function Size (Src : Content_Source'Class) return Size_Estimate
   is (Capabilities (Src).Size);

   --  Whether the source declares itself seekable.
   function Is_Seekable (Src : Content_Source'Class) return Boolean
   is (Capabilities (Src).Seekable);

   --  Whether re-reads yield byte-identical content.
   function Is_Stable (Src : Content_Source'Class) return Boolean
   is (Capabilities (Src).Stability = Stable);

   --  Whether a Single_Use source may still be opened once more (i.e. it can be
   --  read again for a retry without spooling).
   function Is_Repeatable (Src : Content_Source'Class) return Boolean
   is (Capabilities (Src).Repeatability in Reopenable | Random_Access);

   ---------------------------------------------------------------------------
   --  Read-outcome predicates
   ---------------------------------------------------------------------------

   --  Whether the outcome means the stream ended without more data (a clean end
   --  or a failure), so the caller should stop reading.
   --  @param Status The read outcome.
   --  @return True for End_Of_Data and Read_Failed.
   function Is_Terminal (Status : Read_Outcome) return Boolean
   is (Status in End_Of_Data | Read_Failed);

   --  A generic content-source failure error, used when a source has no more
   --  specific error to report. Constructed once, immutable (no global state).
   --  @param Key The locale-neutral message key.
   --  @return A Content_Source_Domain / Internal_Error error carrying Key.
   function Source_Error (Key : String) return Smtplib.Errors.Error;

end Smtplib.Message_Sources;
