--  Smtplib -- root of the Ada 2022 SMTP client and MIME message library.
--
--  This package is the namespace root of a strictly layered ecosystem: an SMTP
--  transport and submission layer, and a message/MIME construction layer, kept
--  independent of one another. The root stays small and stable -- it carries
--  only the library version and the foundational scalar domains (section 7) on
--  which every later layer is built. It declares no operations that would pull
--  in heavy dependencies.
--
--  Distinct scalar types are used wherever accidental interchange would be
--  dangerous: an octet count is not a recipient count, a message size is not a
--  port number, and mixing them is a compile-time error rather than a silent
--  bug.
--
--  Public semantic String values are UTF-8 unless a declaration documents that
--  it is ASCII. Raw message and protocol content uses the octet abstractions
--  (Octet, Octet_Array) rather than String.
package Smtplib is

   pragma Pure;

   --  The released version string of the library's public API surface.
   Library_Version : constant String := "0.1.0-dev";

   ---------------------------------------------------------------------------
   --  Octets and raw content
   ---------------------------------------------------------------------------

   --  A single 8-bit octet -- the unit of raw message and protocol content.
   type Octet is mod 2 ** 8;

   --  An immutable sequence of raw octets. Raw message bytes and on-the-wire
   --  protocol content use this abstraction instead of String.
   type Octet_Array is array (Positive range <>) of Octet;

   ---------------------------------------------------------------------------
   --  Distinct count and size domains
   ---------------------------------------------------------------------------

   --  A count of octets (a length in bytes).
   type Octet_Count is range 0 .. 2 ** 63 - 1;

   --  The size in octets of a complete serialized message.
   type Message_Size is range 0 .. 2 ** 63 - 1;

   --  The size in octets of a single content body or MIME part.
   type Content_Size is range 0 .. 2 ** 63 - 1;

   --  A count of envelope or header recipients.
   type Recipient_Count is range 0 .. 2 ** 31 - 1;

   --  A count of header fields.
   type Header_Count is range 0 .. 2 ** 31 - 1;

   --  A count of MIME entities (parts) in a message tree.
   type Mime_Part_Count is range 0 .. 2 ** 31 - 1;

   --  A count of delivery attempts.
   type Attempt_Count is range 0 .. 2 ** 31 - 1;

   --  A TCP port number. Zero is not a valid destination port, so the domain
   --  starts at one.
   type Port_Number is range 1 .. 65_535;

   ---------------------------------------------------------------------------
   --  Delivery confidence, reusability, repeatability
   ---------------------------------------------------------------------------

   --  How confident the client is that the server accepted responsibility for
   --  a message. Maintained independently from the high-level outcome and
   --  never collapsed into an ordinary success or failure (section 35).
   --  Server acceptance is not proof of final mailbox delivery.
   type Delivery_Confidence is
     (Confirmed_Accepted,
      --  A complete positive final reply was received.
      Likely_Accepted,
      --  Acceptance is probable but not fully confirmed.
      Unknown,
      --  Acceptance could not be determined (for example the connection was
      --  lost after the data terminator but before the final reply).
      Not_Accepted);
      --  The server definitely did not accept responsibility.

   --  Whether a session may be reused after an operation (section 37). A
   --  desynchronized session is never reported as reusable.
   type Session_Reusability is
     (Reusable,
      --  The session is ready for another transaction immediately.
      Reusable_After_Reset,
      --  The session may be reused after a successful RSET.
      Must_Reconnect,
      --  A fresh connection is required before further use.
      Closed);
      --  The session is closed and cannot be reused.

   --  How many times a content source can be read (section 20). Governs retry
   --  eligibility: a single-use source cannot back a retry without spooling.
   type Source_Repeatability is
     (Single_Use,
      --  The source can be read exactly once.
      Reopenable,
      --  The source can be reopened and read again from the start.
      Random_Access);
      --  The source supports repeated positioned reads.

   ---------------------------------------------------------------------------
   --  Size estimates (exact / upper-bound / unknown)
   ---------------------------------------------------------------------------

   --  How precisely a size is known.
   type Size_Determinacy is
     (Exact,
      --  The size is known exactly.
      At_Most,
      --  The size is bounded above by a known value.
      Indeterminate);
      --  The size is not known.

   --  A size estimate that expresses exact, upper-bound, or unknown sizes
   --  without conflating them. Callers must inspect the determinacy before
   --  relying on the value; an indeterminate estimate carries no number.
   type Size_Estimate (Determinacy : Size_Determinacy := Indeterminate) is record
      case Determinacy is
         when Exact | At_Most =>
            Value : Octet_Count;
         when Indeterminate =>
            null;
      end case;
   end record;

   --  An estimate for a size that is known exactly.
   --  @param Count The exact size in octets.
   --  @return An exact size estimate carrying Count.
   function Exact_Size (Count : Octet_Count) return Size_Estimate is
     (Determinacy => Exact, Value => Count);

   --  An estimate for a size bounded above by a known value.
   --  @param Count The largest possible size in octets.
   --  @return An upper-bound size estimate carrying Count.
   function Upper_Bound (Count : Octet_Count) return Size_Estimate is
     (Determinacy => At_Most, Value => Count);

   --  An estimate for a size that cannot be determined.
   --  @return An indeterminate size estimate carrying no number.
   function Unknown_Size return Size_Estimate is
     (Determinacy => Indeterminate);

   --  Whether an estimate carries a concrete octet value.
   --  @param Estimate The size estimate to inspect.
   --  @return True when the estimate is exact or an upper bound.
   function Has_Value (Estimate : Size_Estimate) return Boolean is
     (Estimate.Determinacy in Exact | At_Most);

end Smtplib;
