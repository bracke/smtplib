--  Smtplib.Internal.Network -- the ONLY unit, together with the public
--  Smtplib.Backends.Default_Network that drives it, that touches GNAT.Sockets.
--
--  Every raw-socket concern of the default network backend lives here: name
--  resolution over getaddrinfo, a non-blocking + poll connect, and slice-bounded
--  receive/send, all expressed over backend-neutral value types (octets, socket
--  addresses, an operation context). No GNAT.Sockets type escapes this spec: the
--  socket handle is an opaque private type and the operations report their
--  outcome as ordinary enumeration values, never as exceptions. The dependency
--  boundary audit in tools/check_smtplib permits `with GNAT.Sockets` only in this
--  unit and in Smtplib.Backends.Default_Network, exactly as host file I/O is
--  confined to the file-source and spool units; every other src/ unit is
--  forbidden it.
--
--  Interruptibility. connect/receive/send never block indefinitely: each waits
--  in bounded slices (Poll_Interval), and between slices it re-reads the
--  operation context's cancellation token and monotonic deadline. A tripped token
--  yields Io_Cancelled/Conn_Cancelled; a passed deadline yields
--  Io_Timed_Out/Conn_Timed_Out. Resolution over getaddrinfo is a single blocking
--  system call with no timeout hook, so it is interruptible only at its boundary
--  (checked before the call); the backend's capability query reports that
--  honestly.
--
--  No global mutable state. GNAT.Sockets initialization and finalization are
--  automatic in this runtime (the explicit Initialize/Finalize are obsolescent
--  no-ops), so the backend keeps no process-global socket state and needs no
--  reference counting.
private with GNAT.Sockets;
with Smtplib.Network;
with Smtplib.Network.Clocks;
with Smtplib.Network.Resolution;

package Smtplib.Internal.Network is

   package Net renames Smtplib.Network;
   package Clocks renames Smtplib.Network.Clocks;

   ---------------------------------------------------------------------------
   --  Socket handle
   ---------------------------------------------------------------------------

   --  An opaque, owned socket. It carries a GNAT.Sockets socket and an
   --  "already closed" flag so that Close is idempotent (invariant NET-001).
   --  The single-owner discipline of the Connection interface it backs is
   --  honoured by construction, not by copying: a handle is moved into exactly
   --  one Socket_Connection and closed exactly once.
   type Socket_Handle is private;

   --  Whether the handle currently owns an open socket.
   --  @param Handle The handle to inspect.
   --  @return True while the socket is open (before Close).
   function Is_Open (Handle : Socket_Handle) return Boolean;

   ---------------------------------------------------------------------------
   --  Outcome enumerations
   ---------------------------------------------------------------------------

   --  The outcome of a resolution.
   type Resolve_Outcome is
     (Resolved,        --  Zero or more addresses were produced.
      Name_Not_Found,  --  The name definitively does not resolve.
      Resolve_Timed_Out,
      Resolve_Cancelled,
      Resolve_Failed);

   --  The outcome of a connect attempt.
   type Connect_Outcome is
     (Conn_Ok,         --  A live socket is now owned by the handle.
      Conn_Refused,    --  The peer refused the connection.
      Conn_Timed_Out,  --  The deadline was reached before completion.
      Conn_Cancelled,  --  Cancellation was requested.
      Conn_Failed);    --  The attempt failed for another reason.

   --  The outcome of a receive or send step.
   type Io_Outcome is
     (Io_Data,        --  Octets moved (received into, or all sent).
      Io_Ended,       --  The peer closed the stream cleanly (receive only).
      Io_Timed_Out,   --  The deadline was reached.
      Io_Cancelled,   --  Cancellation was requested.
      Io_Failed);     --  The transport failed.

   ---------------------------------------------------------------------------
   --  Resolution
   ---------------------------------------------------------------------------

   --  Upper bound on addresses a single resolution returns, matching the
   --  resolver result-list ceiling so no conversion can overflow.
   Max_Addresses : constant := Smtplib.Network.Resolution.Max_Resolved_Addresses;

   subtype Result_Count is Natural range 0 .. Max_Addresses;

   type Address_Buffer is array (1 .. Max_Addresses) of Net.Socket_Address;

   --  Resolve Host into up to Max socket addresses, each stamped with Port,
   --  ordered by Preference (A and AAAA; forward resolution only, never reverse
   --  DNS). Bounded by the smaller of Max and Max_Addresses. Cancellation and
   --  the deadline are honoured at the call boundary only (getaddrinfo cannot be
   --  interrupted mid-call).
   --  @param Host The host name or IP literal to resolve.
   --  @param Port The port to stamp on every resolved address.
   --  @param Preference The family ordering preference.
   --  @param Max The caller's result cap (further bounded by Max_Addresses).
   --  @param Context The clock/deadline/cancellation context.
   --  @param Items The resolved addresses (1 .. Count).
   --  @param Count How many addresses were produced.
   --  @param Result The resolution outcome.
   procedure Resolve
     (Host       : String;
      Port       : Smtplib.Port_Number;
      Preference : Net.Family_Preference;
      Max        : Natural;
      Context    : Clocks.Operation_Context;
      Items      : out Address_Buffer;
      Count      : out Result_Count;
      Result     : out Resolve_Outcome);

   ---------------------------------------------------------------------------
   --  Connect
   ---------------------------------------------------------------------------

   --  Connect to Target, honouring the deadline and cancellation in Context.
   --  Uses a non-blocking connect followed by a slice-bounded writability poll,
   --  so no call blocks longer than one Poll_Interval slice and both the
   --  cancellation token and the deadline are observed between slices. On
   --  Conn_Ok the socket is owned by Handle; on any other outcome the socket is
   --  closed and Handle owns nothing.
   --  @param Handle The handle to fill with the new socket on success.
   --  @param Target The resolved address to connect to.
   --  @param Context The clock/deadline/cancellation context.
   --  @param Result The connect outcome.
   procedure Connect
     (Handle  : out Socket_Handle;
      Target  : Net.Socket_Address;
      Context : Clocks.Operation_Context;
      Result  : out Connect_Outcome);

   ---------------------------------------------------------------------------
   --  Receive / send
   ---------------------------------------------------------------------------

   --  Receive available octets into Into. On Io_Data the octets occupy
   --  Into (Into'First .. Last) with Last >= Into'First; on any other outcome
   --  Last is Into'First - 1. Waits in bounded slices, re-checking cancellation
   --  and the deadline between them, so it never blocks past the deadline and
   --  never returns zero octets with Io_Data.
   --  @param Handle The open handle to read from.
   --  @param Into The buffer to fill.
   --  @param Context The clock/deadline/cancellation context.
   --  @param Last The last index written (Into'First - 1 when no data).
   --  @param Result The receive outcome.
   procedure Receive
     (Handle  : in out Socket_Handle;
      Into    : out Octet_Array;
      Context : Clocks.Operation_Context;
      Last    : out Natural;
      Result  : out Io_Outcome);

   --  Send the whole slice Data. On Io_Data every octet was transferred and
   --  Sent = Data'Length; on any other outcome Sent is the exact number of
   --  octets that did reach the transport (0 .. Data'Length - 1). Loops over
   --  the unsent remainder in bounded slices, re-checking cancellation and the
   --  deadline between them.
   --  @param Handle The open handle to write to.
   --  @param Data The octets to send in full.
   --  @param Context The clock/deadline/cancellation context.
   --  @param Sent The exact number of octets transferred.
   --  @param Result The send outcome.
   procedure Send_All
     (Handle  : in out Socket_Handle;
      Data    : Octet_Array;
      Context : Clocks.Operation_Context;
      Sent    : out Natural;
      Result  : out Io_Outcome);

   --  Close the socket and release it. Idempotent: a second call is a safe
   --  no-op and never fails (invariant NET-001).
   --  @param Handle The handle to close in place.
   procedure Close (Handle : in out Socket_Handle);

private

   type Socket_Handle is record
      Socket : GNAT.Sockets.Socket_Type := GNAT.Sockets.No_Socket;
      Open   : Boolean                  := False;
   end record;

   function Is_Open (Handle : Socket_Handle) return Boolean is (Handle.Open);

end Smtplib.Internal.Network;
