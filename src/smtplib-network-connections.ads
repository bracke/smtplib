--  Smtplib.Network.Connections -- the backend-neutral connection interface
--  (section 14).
--
--  A Connection is a live, bidirectional octet stream. It is a limited
--  interface: values are never copied or assigned, so a connection has exactly
--  one logical owner at all times (invariant NET-001). Concurrency is coarse --
--  different sessions may run on different tasks at once, but a single
--  connection (and the session that owns it) is operated by one task at a time;
--  the interface performs no internal locking and assumes that discipline.
--
--  The stream carries no socket, file descriptor, or TLS type: those live only
--  in the concrete backend that implements this interface. Timeouts and
--  cancellation are properties the concrete connection is constructed with (from
--  an Operation_Context), so the three stream operations stay minimal.
--
--  Two contracts are load-bearing. Read never silently returns zero bytes
--  forever: it always reports a definite status -- data delivered, a clean end
--  of stream, a deadline reached, a cancellation, or a failure. Write_All either
--  writes the entire slice or reports a non-success status together with the
--  exact number of octets it did transfer, so a partial write is never mistaken
--  for a whole one. Close is idempotent: calling it on an already-closed
--  connection is a safe no-op.
with Smtplib.Network.Clocks;

package Smtplib.Network.Connections is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  Read
   ---------------------------------------------------------------------------

   --  The definite outcome of a single Read. Exactly one applies; a read never
   --  reports "nothing happened".
   type Read_Status is
     (Received,        --  Octets were placed in Into (Into'First .. Last).
      End_Of_Stream,   --  The peer closed cleanly; no further data will arrive.
      Read_Timed_Out,  --  The operation deadline was reached before any data.
      Read_Cancelled,  --  Cancellation was requested before any data.
      Read_Failed);    --  The underlying transport failed.

   ---------------------------------------------------------------------------
   --  Write
   ---------------------------------------------------------------------------

   --  The disposition of a Write_All. Only Fully_Written means the entire slice
   --  reached the transport.
   type Write_Status is
     (Fully_Written,    --  The whole slice was written.
      Write_Timed_Out,  --  The deadline was reached mid-write.
      Write_Cancelled,  --  Cancellation was requested mid-write.
      Write_Failed);    --  The underlying transport failed mid-write.

   --  The result of Write_All: a status and the exact number of octets that
   --  were transferred. Bytes_Written equals the slice length if and only if
   --  Status is Fully_Written, so a caller can always resume or diagnose a
   --  short write precisely.
   type Write_Result is record
      Status        : Write_Status := Write_Failed;
      Bytes_Written : Natural      := 0;
   end record;

   ---------------------------------------------------------------------------
   --  The connection interface
   ---------------------------------------------------------------------------

   --  A live octet stream with a single logical owner. Limited: never copied.
   type Connection is limited interface;

   --  Read available octets into Into. On Received, the delivered octets occupy
   --  Into (Into'First .. Last) and Last >= Into'First; on any other status
   --  Last is Into'First - 1 (an empty slice). A Read blocks at most until the
   --  operation deadline and never returns zero octets with a Received status.
   --  @param Conn The connection, advanced in place.
   --  @param Into The buffer to fill.
   --  @param Last The index of the last octet written (empty slice otherwise).
   --  @param Result The definite read outcome.
   procedure Read
     (Conn   : in out Connection;
      Into   : out Octet_Array;
      Last   : out Natural;
      Result : out Read_Status) is abstract;

   --  Write the entire slice Data. On success every octet is transferred and
   --  Result.Status is Fully_Written with Bytes_Written = Data'Length. On any
   --  failure Result.Status is non-success and Bytes_Written is the exact count
   --  of octets that did reach the transport (0 .. Data'Length - 1).
   --  @param Conn The connection, advanced in place.
   --  @param Data The octets to write in full.
   --  @param Result The write disposition and exact transferred count.
   procedure Write_All
     (Conn   : in out Connection;
      Data   : Octet_Array;
      Result : out Write_Result) is abstract;

   --  Close the connection and release its resources. Idempotent: a second call
   --  on an already-closed connection is a safe no-op and never fails.
   --  @param Conn The connection, closed in place.
   procedure Close (Conn : in out Connection) is abstract;

   --  A reference to a live connection, as handed out by a Connector. Ownership
   --  of the referent transfers to the receiver, preserving the single-owner
   --  rule (invariant NET-001).
   type Connection_Reference is access all Connection'Class;

   ---------------------------------------------------------------------------
   --  Convenience predicates over a read status
   ---------------------------------------------------------------------------

   --  Whether the status indicates the stream ended without more data (a clean
   --  close or a failure), so the caller should stop reading.
   --  @param Status The read status.
   --  @return True for End_Of_Stream and Read_Failed.
   function Is_Terminal (Status : Read_Status) return Boolean is
     (Status in End_Of_Stream | Read_Failed);

   --  The operation context re-exported for convenience, so a unit that drives
   --  connections needs only this with-clause to name a context.
   subtype Operation_Context is Clocks.Operation_Context;

end Smtplib.Network.Connections;
